package proxy

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Router is a http.Handler that decides how each request should be handled, attaches that
// Decision to the request's context, and then passes the request on accordingly. Everything
// downstream of the Router reads the route from the Decision rather than looking it up again.
type Router struct {
	manager  *Manager
	next     http.Handler
	unrouted http.Handler
}

// NewRouter creates a Router that passes requests for the manager's routes to next and the rest to
// unrouted, redirecting secondary domains of RedirectToPrimary routes and refusing malformed hosts.
func NewRouter(manager *Manager, next http.Handler, unrouted http.Handler) *Router {
	return &Router{
		manager:  manager,
		next:     next,
		unrouted: unrouted,
	}
}

func (r *Router) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	decision := r.manager.Decide(request)
	request = request.WithContext(withDecision(request.Context(), decision))

	switch decision.outcome {
	case OutcomeProxy:
		r.next.ServeHTTP(writer, request)
	case OutcomeRedirect:
		// Applied first so that the rules can't change where the redirect goes.
		rewriteHeaders(writer.Header(), decision.route)
		http.Redirect(writer, request, decision.redirect, http.StatusPermanentRedirect)
	case OutcomeMalformed:
		slog.Debug("Refused request with a malformed host", "host", request.Host)
		http.Error(writer, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
	default:
		slog.Debug("No route found for request", "host", request.Host)
		r.unrouted.ServeHTTP(writer, request)
	}
}

// Outcome describes what should be done with a request.
type Outcome int

const (
	// OutcomeUnrouted means the request doesn't match a route that can currently be served.
	OutcomeUnrouted Outcome = iota
	// OutcomeRedirect means the request should be redirected to the route's primary domain.
	OutcomeRedirect
	// OutcomeProxy means the request should be proxied to the decision's upstream.
	OutcomeProxy
	// OutcomeMalformed means the request's host isn't valid, so the request should be refused.
	OutcomeMalformed
)

// Decision is the result of routing a single request. It is made once, as early as possible,
// and stored in the request's context so every later stage acts on the same route and upstream
// even if the configuration is reloaded while the request is in flight.
//
// Decisions can only be made by a Manager. A nil Decision behaves as an unrouted one.
type Decision struct {
	outcome  Outcome
	host     string
	route    *Route
	upstream Upstream
	redirect string
}

// Decide works out how the given request should be handled, using a single consistent view of
// the configured routes. The upstream is chosen here, so it can't change later in the request.
func (m *Manager) Decide(request *http.Request) *Decision {
	// SECURITY INVARIANT: upstreams are sent the host as the client wrote it, so anything that could
	// be read as a different host to the one routed must be refused before a route is chosen.
	if !validAuthority(request.Host) {
		return &Decision{outcome: OutcomeMalformed}
	}

	host := normaliseHost(request.Host)
	route := m.routeForDomain(host)
	if route == nil || len(route.Upstreams) == 0 {
		return &Decision{outcome: OutcomeUnrouted, host: host}
	}

	if route.RedirectToPrimary && !strings.EqualFold(route.Domains[0], host) {
		target := &url.URL{
			Scheme:   "http",
			Host:     route.Domains[0],
			Path:     request.URL.Path,
			RawPath:  request.URL.RawPath,
			RawQuery: request.URL.RawQuery,
		}
		if request.TLS != nil {
			target.Scheme = "https"
		}
		return &Decision{outcome: OutcomeRedirect, host: host, route: route, redirect: target.String()}
	}

	return &Decision{
		outcome:  OutcomeProxy,
		host:     host,
		route:    route,
		upstream: route.Upstreams[rand.IntN(len(route.Upstreams))],
	}
}

// Outcome returns what should be done with the request.
func (d *Decision) Outcome() Outcome {
	if d == nil {
		return OutcomeUnrouted
	}
	return d.outcome
}

// Host returns the normalised host the request was for: lowercase, with no port or trailing dot. It
// is empty if the host was malformed.
func (d *Decision) Host() string {
	if d == nil {
		return ""
	}
	return d.host
}

// Route returns the route the request matched, or nil if it was unrouted.
func (d *Decision) Route() *Route {
	if d == nil {
		return nil
	}
	return d.route
}

// Upstream returns the upstream the request should be proxied to. It is only meaningful if the
// outcome is OutcomeProxy.
func (d *Decision) Upstream() Upstream {
	if d == nil {
		return Upstream{}
	}
	return d.upstream
}

// RedirectURL returns the URL the request should be redirected to. It is only meaningful if the
// outcome is OutcomeRedirect.
func (d *Decision) RedirectURL() string {
	if d == nil {
		return ""
	}
	return d.redirect
}

func (d *Decision) allowsDial(addr string) bool {
	if d.Outcome() != OutcomeProxy {
		return false
	}

	addr = normaliseAddress(addr)
	if d.upstream.Host == addr {
		return true
	}
	for i := range d.route.ErrorMappings {
		if d.route.ErrorMappings[i].Upstream == addr {
			return true
		}
	}
	return false
}

type decisionContextKey struct{}

func withDecision(ctx context.Context, decision *Decision) context.Context {
	return context.WithValue(ctx, decisionContextKey{}, decision)
}

// DecisionFromContext returns the Decision a Router attached to a request's context, or nil if
// there isn't one.
func DecisionFromContext(ctx context.Context) *Decision {
	decision, _ := ctx.Value(decisionContextKey{}).(*Decision)
	return decision
}

// HttpRedirector is a http.Handler that redirects all requests to HTTPS.
type HttpRedirector struct {
}

func (h *HttpRedirector) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	host := normaliseHost(request.Host)

	// Make sure the host isn't garbage
	if !validAuthority(request.Host) || !IsDomainName(host) {
		slog.Debug("Invalid host header from HTTP client, not redirecting", "host", request.Host)
		writer.WriteHeader(http.StatusBadRequest)
		return
	}

	targetUrl := url.URL{
		Scheme:   "https",
		Host:     host,
		Path:     request.URL.Path,
		RawPath:  request.URL.RawPath,
		RawQuery: request.URL.RawQuery,
	}
	http.Redirect(writer, request, targetUrl.String(), http.StatusPermanentRedirect)
}

// validAuthority reports whether authority is a single domain name, IPv4 address or bracketed IPv6
// address, optionally followed by a port. As in RFC 3986, the port may be empty.
func validAuthority(authority string) bool {
	host, port := authority, ""
	if i := strings.LastIndexByte(authority, ':'); i > strings.LastIndexByte(authority, ']') {
		host, port = authority[:i], authority[i+1:]
	}
	if port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
	}

	if inner, ok := strings.CutPrefix(host, "["); ok {
		inner, ok = strings.CutSuffix(inner, "]")
		addr, err := netip.ParseAddr(inner)
		// Zones can contain any characters, and have no meaning to other machines.
		return ok && err == nil && addr.Is6() && addr.Zone() == ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Is4()
	}
	return IsDomainName(host)
}

// normaliseHost converts a Host header or SNI server name to the form routes are looked up by:
// lowercase, without any port, brackets or trailing dot.
func normaliseHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return normaliseDomain(host)
}

func normaliseDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(domain), ".")
}
