package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CertificateProvider defines the interface for providing certificates to a Manager.
//
// GetExistingCertificate should return a nil certificate and no error if there is no usable stored certificate, and
// only return an error if the lookup itself failed.
type CertificateProvider interface {
	GetCertificate(
		ctx context.Context,
		preferredSupplier string,
		subject string,
		altNames []string,
	) (*tls.Certificate, error)
	GetExistingCertificate(preferredSupplier string, subject string, altNames []string) (*tls.Certificate, error)
}

// Manager is responsible for maintaining a set of routes, mapping domains to those routes, and refreshing the
// certificates for those routes.
type Manager struct {
	provider CertificateProvider
	routes   routeMap

	passMutex   sync.Mutex
	passRunning bool
	passPending bool
	retryTimer  *time.Timer
	retryDelay  time.Duration
}

// NewManager creates a new route provider. Routes should be set using the SetRoutes method after creation.
// If the provider is nil, then the manager will not obtain certificates and CertificateForClient will always return
// an error.
func NewManager(provider CertificateProvider) *Manager {
	return &Manager{
		provider: provider,
	}
}

// SetRoutes replaces all previously registered routes with the given new routes. This func may block while new
// certificates are obtained; during this time the old routes will continue to be served to avoid too much disruption.
//
// If a fallback is specified, then that route will be used for any requests that don't otherwise a route.
func (m *Manager) SetRoutes(ctx context.Context, newRoutes []*Route, fallback *Route) error {
	if len(newRoutes) == 0 {
		slog.Warn("No routes configured, Centauri will not proxy anything")
	} else {
		slog.Debug("Configuring proxy manager", "routes", len(newRoutes), "fallback", fallback != nil)
	}

	if fallback != nil && !slices.Contains(newRoutes, fallback) {
		newRoutes = append(slices.Clone(newRoutes), fallback)
	}

	for i := range newRoutes {
		m.loadCertificate(newRoutes[i], m.currentCertificate(newRoutes[i]))
	}

	if err := m.routes.Update(newRoutes, fallback); err != nil {
		return err
	}

	go m.CheckCertificates(ctx)
	return nil
}

// CertificateForClient returns a certificate (if one exists) for the domain specified in the provided
// client hello. If no certificate is available, nil is returned. The error return value is unused, but
// is kept to maintain compatibility with the tls.Config.GetCertificate func signature.
func (m *Manager) CertificateForClient(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if m.provider == nil {
		return nil, errors.New("this manager does not support obtaining certificates")
	}

	route := m.routes.Get(normaliseHost(hello.ServerName))
	if route == nil {
		return nil, nil
	}
	return route.Certificate(), nil
}

// CheckCertificates checks and updates the certificates required for registered routes.
// It should be called periodically to renew certificates and obtain new OCSP staples.
// If a check is already running, it returns immediately and that check runs again once it finishes.
func (m *Manager) CheckCertificates(ctx context.Context) {
	if m.provider == nil {
		return
	}

	m.passMutex.Lock()
	if m.passRunning {
		m.passPending = true
		m.passMutex.Unlock()
		return
	}
	m.passRunning = true
	m.passMutex.Unlock()

	failed := make(map[string]bool)
	for {
		m.checkPass(ctx, failed)

		m.passMutex.Lock()
		if !m.passPending {
			m.passRunning = false
			m.scheduleRetry(ctx)
			m.passMutex.Unlock()
			return
		}
		m.passPending = false
		m.passMutex.Unlock()
	}
}

// MonitorCertificates periodically calls CheckCertificates until the context is cancelled.
// It blocks and is intended to be run in its own goroutine.
func (m *Manager) MonitorCertificates(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			slog.Info("Checking for certificate validity...")
			m.CheckCertificates(ctx)
		}
	}
}

const (
	certificateRetryMinDelay = 10 * time.Minute
	certificateRetryMaxDelay = 6 * time.Hour
)

// scheduleRetry must be called with passMutex held.
func (m *Manager) scheduleRetry(ctx context.Context) {
	if ctx.Err() != nil || !m.hasUncertifiedRoutes() {
		if m.retryTimer != nil {
			m.retryTimer.Stop()
			m.retryTimer = nil
		}
		m.retryDelay = 0
		return
	}

	if m.retryTimer != nil {
		return
	}

	m.retryDelay = min(max(m.retryDelay*2, certificateRetryMinDelay), certificateRetryMaxDelay)
	slog.Info("Some routes have no certificate, will check again", "delay", m.retryDelay)
	m.retryTimer = time.AfterFunc(m.retryDelay, func() {
		m.passMutex.Lock()
		m.retryTimer = nil
		m.passMutex.Unlock()
		m.CheckCertificates(ctx)
	})
}

func (m *Manager) hasUncertifiedRoutes() bool {
	return slices.ContainsFunc(m.routes.Routes(), func(r *Route) bool { return r.Certificate() == nil })
}

func (m *Manager) checkPass(ctx context.Context, failed map[string]bool) {
	routes := m.routes.Routes()
	for i := range routes {
		if !slices.Contains(m.routes.Routes(), routes[i]) {
			continue
		}

		key := certificateKey(routes[i])
		if failed[key] {
			m.loadCertificate(routes[i], routes[i].Certificate())
			continue
		}

		if !m.updateCert(ctx, routes[i]) {
			failed[key] = true
		}
	}
}

// loadCertificate attempts to load an existing certificate for use with the given route, to enable it to be served
// immediately without waiting for certificate renewals. If the lookup fails, the route is given the current
// certificate instead, so that a temporary problem with the certificate store doesn't stop it being served.
func (m *Manager) loadCertificate(route *Route, current *tls.Certificate) {
	if m.provider == nil {
		return
	}

	primary, alts := route.CertificateNames()
	cert, err := m.provider.GetExistingCertificate(route.Provider, primary, alts)
	if err != nil {
		slog.Error(
			"Unable to load existing certificate, keeping current certificate",
			"route",
			route.Domains[0],
			"error",
			err,
		)
		cert = current
	} else if cert == nil {
		slog.Info(
			"No existing certificate found, route will not be served until cert is obtained",
			"route", route.Domains[0],
		)
	}
	route.setCertificate(cert)
}

// currentCertificate returns the certificate currently being served for the given route's certificate names, if any.
// The route itself need not be registered: routes are recreated whenever the config changes.
func (m *Manager) currentCertificate(route *Route) *tls.Certificate {
	if cert := route.Certificate(); cert != nil {
		return cert
	}

	key := certificateKey(route)
	for _, existing := range m.routes.Routes() {
		if certificateKey(existing) == key {
			if cert := existing.Certificate(); cert != nil {
				return cert
			}
		}
	}
	return nil
}

// routeForDomain returns the route that can currently serve the given domain, or nil if there is none or it
// doesn't have a certificate yet.
func (m *Manager) routeForDomain(domain string) *Route {
	route := m.routes.Get(domain)

	if route == nil || (m.provider != nil && route.Certificate() == nil) {
		return nil
	}

	return route
}

// updateCert updates the certificate for the given route, reporting whether it succeeded.
func (m *Manager) updateCert(ctx context.Context, route *Route) bool {
	primary, alts := route.CertificateNames()
	cert, err := m.provider.GetCertificate(ctx, route.Provider, primary, alts)
	if err != nil {
		slog.Error("Failed to update certificate", "route", route.Domains[0], "error", err)
		m.loadCertificate(route, route.Certificate())
		return false
	}

	route.setCertificate(cert)
	return true
}

func certificateKey(route *Route) string {
	primary, alts := route.CertificateNames()
	return route.Provider + "\x00" + primary + "\x00" + strings.Join(alts, "\x00")
}

// routeMap holds the current set of routes. Each update publishes a new immutable snapshot, so
// readers always see a consistent set of routes, domains and fallback.
type routeMap struct {
	current atomic.Pointer[routeSnapshot]
}

type routeSnapshot struct {
	domains  map[string]*Route
	routes   []*Route
	fallback *Route
}

// Update replaces all known routes and the fallback with the ones provided.
func (r *routeMap) Update(routes []*Route, fallback *Route) error {
	snapshot := &routeSnapshot{
		domains:  make(map[string]*Route),
		routes:   slices.Clone(routes),
		fallback: fallback,
	}

	for i := range routes {
		route := routes[i]
		for j := range route.Domains {
			if !IsDomainName(route.Domains[j]) {
				return fmt.Errorf("invalid domain name: %s", route.Domains[j])
			}

			snapshot.domains[normaliseDomain(route.Domains[j])] = route
		}
	}

	r.current.Store(snapshot)
	return nil
}

// Get retrieves the route for the given domain, the fallback if there is no match, or nil if
// there is neither.
func (r *routeMap) Get(domain string) *Route {
	snapshot := r.current.Load()
	if snapshot == nil {
		return nil
	}
	if route := snapshot.domains[normaliseDomain(domain)]; route != nil {
		return route
	}
	return snapshot.fallback
}

func (r *routeMap) Routes() []*Route {
	if snapshot := r.current.Load(); snapshot != nil {
		return snapshot.routes
	}
	return nil
}
