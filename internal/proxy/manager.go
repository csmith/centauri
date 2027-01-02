package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CertificateProvider defines the interface for providing certificates to a Manager.
//
// Suppliers should return the names of the suppliers to get certificates from for a route with the given preferred
// suppliers, in order of preference. If there are no preferred suppliers, the provider picks its own.
//
// GetExistingCertificate should return a nil certificate and no error if there is no usable stored certificate, and
// only return an error if the lookup itself failed.
type CertificateProvider interface {
	Suppliers(preferred []string) []string
	GetCertificate(ctx context.Context, supplier string, subject string, altNames []string) (*tls.Certificate, error)
	GetExistingCertificate(supplier string, subject string, altNames []string) (*tls.Certificate, error)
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

// NewManager creates a manager with no routes; set them with SetRoutes. With a nil provider, the
// manager obtains no certificates and CertificateForClient always returns an error.
func NewManager(provider CertificateProvider) *Manager {
	return &Manager{
		provider: provider,
	}
}

// SetRoutes replaces all previously registered routes with the given new routes. This func may block while new
// certificates are obtained; during this time the old routes will continue to be served to avoid too much disruption.
//
// If a fallback is specified, then that route will be used for any requests that don't otherwise a route.
func (m *Manager) SetRoutes(ctx context.Context, newRoutes []*Route, fallback *Route) {
	if len(newRoutes) == 0 {
		slog.Warn("No routes configured, Centauri will not proxy anything")
	} else {
		slog.Debug("Configuring proxy manager", "routes", len(newRoutes), "fallback", fallback != nil)
	}

	if fallback != nil && !slices.Contains(newRoutes, fallback) {
		newRoutes = append(slices.Clone(newRoutes), fallback)
	}

	if m.provider != nil {
		for _, route := range newRoutes {
			route.setSuppliers(m.provider.Suppliers(route.Providers))
			for _, supplier := range route.suppliers() {
				m.loadCertificate(route, supplier, m.currentCertificate(route, supplier))
			}
		}
	}

	m.routes.Update(newRoutes, fallback)
	go m.CheckCertificates(ctx)
}

// CertificateForClient returns a certificate (if one exists) for the domain specified in the provided client
// hello, picking the route's most preferred one that the client supports. If no certificate is available, nil is
// returned. The error return value is unused, but is kept to maintain compatibility with the
// tls.Config.GetCertificate func signature.
func (m *Manager) CertificateForClient(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if m.provider == nil {
		return nil, errors.New("this manager does not support obtaining certificates")
	}

	route := m.routes.Get(normaliseHost(hello.ServerName))
	if route == nil {
		return nil, nil
	}
	return route.certificateForClient(hello), nil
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
	if ctx.Err() != nil || !m.hasMissingCertificates() {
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
	slog.Info("Some routes are missing a certificate, will check again", "delay", m.retryDelay)
	m.retryTimer = time.AfterFunc(m.retryDelay, func() {
		m.passMutex.Lock()
		m.retryTimer = nil
		m.passMutex.Unlock()
		m.CheckCertificates(ctx)
	})
}

func (m *Manager) hasMissingCertificates() bool {
	return slices.ContainsFunc(m.routes.Routes(), (*Route).isMissingCertificate)
}

func (m *Manager) checkPass(ctx context.Context, failed map[string]bool) {
	for _, route := range m.routes.Routes() {
		suppliers := route.suppliers()
		if len(suppliers) == 0 {
			slog.Error("No certificate provider is available for route", "route", route.Domains[0])
		}

		for _, supplier := range suppliers {
			if !slices.Contains(m.routes.Routes(), route) {
				break
			}

			key := certificateKey(route, supplier)
			if failed[key] {
				m.loadCertificate(route, supplier, route.certificateFrom(supplier))
				continue
			}

			if !m.updateCert(ctx, route, supplier) {
				failed[key] = true
			}
		}
	}
}

// loadCertificate attempts to load an existing certificate from the supplier for use with the given route, to enable
// it to be served immediately without waiting for certificate renewals. If the lookup fails, the route is given the
// current certificate instead, so that a temporary problem with the certificate store doesn't stop it being served.
func (m *Manager) loadCertificate(route *Route, supplier string, current *tls.Certificate) {
	primary, alts := route.CertificateNames()
	cert, err := m.provider.GetExistingCertificate(supplier, primary, alts)
	if err != nil {
		slog.Error(
			"Unable to load existing certificate, keeping current certificate",
			"route", route.Domains[0],
			"provider", supplier,
			"error", err,
		)
		cert = current
	} else if cert == nil {
		slog.Info(
			"No existing certificate found, it will not be served until it is obtained",
			"route", route.Domains[0],
			"provider", supplier,
		)
	}
	route.setCertificate(supplier, cert)
}

// currentCertificate returns the supplier's certificate currently being served for the given route's certificate
// names, if any. The route itself need not be registered: routes are recreated whenever the config changes.
func (m *Manager) currentCertificate(route *Route, supplier string) *tls.Certificate {
	if cert := route.certificateFrom(supplier); cert != nil {
		return cert
	}

	key := certificateKey(route, supplier)
	for _, existing := range m.routes.Routes() {
		if certificateKey(existing, supplier) == key {
			if cert := existing.certificateFrom(supplier); cert != nil {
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

	if route == nil || (m.provider != nil && !route.hasCertificate()) {
		return nil
	}

	return route
}

// updateCert updates the supplier's certificate for the given route, reporting whether it succeeded.
func (m *Manager) updateCert(ctx context.Context, route *Route, supplier string) bool {
	primary, alts := route.CertificateNames()
	cert, err := m.provider.GetCertificate(ctx, supplier, primary, alts)
	if err != nil {
		slog.Error("Failed to update certificate", "route", route.Domains[0], "provider", supplier, "error", err)
		m.loadCertificate(route, supplier, route.certificateFrom(supplier))
		return false
	}

	route.setCertificate(supplier, cert)
	return true
}

func certificateKey(route *Route, supplier string) string {
	primary, alts := route.CertificateNames()
	return supplier + "\x00" + primary + "\x00" + strings.Join(alts, "\x00")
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
func (r *routeMap) Update(routes []*Route, fallback *Route) {
	snapshot := &routeSnapshot{
		domains:  make(map[string]*Route),
		routes:   slices.Clone(routes),
		fallback: fallback,
	}

	for i := range routes {
		route := routes[i]
		for j := range route.Domains {
			snapshot.domains[normaliseDomain(route.Domains[j])] = route
		}
	}

	r.current.Store(snapshot)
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
