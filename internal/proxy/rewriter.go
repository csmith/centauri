package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
)

// ParseCIDRList parses a comma-separated list of CIDR ranges, as accepted by the trusted-downstreams
// option. Entries consisting only of whitespace are ignored.
func ParseCIDRList(downstreams string) ([]net.IPNet, error) {
	var res []net.IPNet
	parts := strings.Split(downstreams, ",")
	for i := range parts {
		v := strings.TrimSpace(parts[i])
		if v != "" {
			_, ipNet, err := net.ParseCIDR(v)
			if err != nil {
				return nil, fmt.Errorf("failed to parse CIDR range %q: %w", v, err)
			}
			res = append(res, *ipNet)
		}
	}
	return res, nil
}

// Rewriter facilitates rewriting HTTP requests and responses according to the Decision a Router
// attached to the request.
type Rewriter struct {
	forwarding  xForwardedForDecorator
	decorators  []Decorator
	transport   http.RoundTripper
	errorClient *http.Client
}

// NewRewriter creates a new Rewriter. X-Forwarded-* headers are accepted from clients in
// trustedDownstreams. If onBlock is non-nil it is called whenever a request to an upstream is
// refused.
func NewRewriter(trustedDownstreams []net.IPNet, onBlock func(BlockReason)) *Rewriter {
	transport := newUpstreamTransport(onBlock)
	return &Rewriter{
		forwarding:  xForwardedForDecorator{trustedDownstreams: trustedDownstreams},
		decorators:  []Decorator{NewUserAgentDecorator()},
		transport:   transport,
		errorClient: newErrorClient(transport),
	}
}

// Transport returns the http.RoundTripper that requests rewritten by RewriteRequest must be sent
// with. It refuses requests that haven't been rewritten.
func (r *Rewriter) Transport() http.RoundTripper {
	return r.transport
}

// AddDecorator adds a new Decorator to the chain that is applied to each request. Decorators run
// after client-supplied forwarding and identity headers have been removed, so may set them.
func (r *Rewriter) AddDecorator(d Decorator) {
	r.decorators = append(r.decorators, d)
}

// RewriteRequest points the given request at the upstream chosen by its Decision. If the request
// has no Decision, or it isn't to be proxied, the request is left without a destination so it
// can't be proxied anywhere. Client-supplied forwarding and identity headers are removed before
// any decorators run. It satisfies the signature of the Rewrite field of httputil.ReverseProxy.
func (r *Rewriter) RewriteRequest(p *httputil.ProxyRequest) {
	decision := DecisionFromContext(p.In.Context())
	if decision.Outcome() != OutcomeProxy {
		slog.Error("Refusing to proxy request without a routing decision", "host", p.In.Host)
		// Make sure we're not going to proxy to an absolute url
		p.Out.URL.Scheme = ""
		p.Out.URL.Host = ""
		return
	}

	// SECURITY INVARIANT: client-supplied headers that upstreams may trust are removed here, before
	// anything sets Centauri's own values for them. The request is then marked so the upstream
	// transport will send it.
	if removed := sanitiseHeaders(p.Out.Header); len(removed) > 0 {
		slog.Debug("Removed client-supplied headers", "host", p.In.Host, "headers", removed)
	}
	r.forwarding.Decorate(p.In, p.Out)
	for i := range r.decorators {
		r.decorators[i].Decorate(p.In, p.Out)
	}
	p.Out = p.Out.WithContext(withSanitised(p.Out.Context()))

	p.Out.URL.Scheme = "http"
	p.Out.URL.Host = decision.Upstream().Host
}

// RewriteResponse modifies the given response according to the request's route.
// It satisfies the signature of the ModifyResponse field of httputil.ReverseProxy.
// If the response has an error status code that the route maps to an error upstream, the
// response is replaced with one fetched from that upstream.
func (r *Rewriter) RewriteResponse(response *http.Response) error {
	if response.StatusCode >= 400 {
		r.replaceWithUpstreamErrorPage(response)
	}
	r.rewriteHeaders(response.Header, response.Request)
	return nil
}

// RewriteError handles the reverse proxy being unable to get a usable response from the upstream,
// either because it could not be contacted or because it could not be proxied. It satisfies the
// signature of the ErrorHandler field of httputil.ReverseProxy. If the route maps the status code
// to an error upstream then a response is served from it; otherwise fn is called to serve a
// fallback response. If the client cancelled the request, fn is called without trying an error
// upstream.
func (r *Rewriter) RewriteError(
	fn func(http.ResponseWriter, *http.Request, error),
) func(http.ResponseWriter, *http.Request, error) {
	return func(writer http.ResponseWriter, req *http.Request, err error) {
		if ClientCancelled(req) {
			slog.Debug("Client cancelled request before upstream responded", "host", req.Host, "error", err)
			fn(writer, req, err)
			return
		}

		slog.Warn("Failed to connect to upstream", "host", req.Host, "error", err)

		if r.serveUpstreamErrorPage(writer, req, http.StatusBadGateway) {
			return
		}

		r.rewriteHeaders(writer.Header(), req)
		fn(writer, req, err)
	}
}

// ClientCancelled reports whether the given request failed because the client went away (for
// example, by closing the connection) rather than because of a problem with the upstream.
func ClientCancelled(req *http.Request) bool {
	return errors.Is(req.Context().Err(), context.Canceled)
}

// rewriteHeaders adjusts the headers according to the rules in the request's route.
func (r *Rewriter) rewriteHeaders(headers http.Header, request *http.Request) {
	route := DecisionFromContext(request.Context()).Route()
	if route == nil {
		return
	}

	for i := range route.Headers {
		switch route.Headers[i].Operation {
		case HeaderOpDelete:
			headers.Del(route.Headers[i].Name)
		case HeaderOpAdd:
			headers.Add(route.Headers[i].Name, route.Headers[i].Value)
		case HeaderOpReplace:
			headers.Set(route.Headers[i].Name, route.Headers[i].Value)
		case HeaderOpDefault:
			if headers.Get(route.Headers[i].Name) == "" {
				headers.Set(route.Headers[i].Name, route.Headers[i].Value)
			}
		}
	}
}
