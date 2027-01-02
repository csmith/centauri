package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

// BlockReason describes why a request to an upstream was refused.
type BlockReason string

const (
	// BlockedDial means a connection was to an address that isn't an upstream of the request's route.
	BlockedDial BlockReason = "dial"
	// BlockedUnsanitised means a request's headers hadn't been sanitised.
	BlockedUnsanitised BlockReason = "unsanitised"
	// BlockedTarget means a request's URL wasn't to an upstream of the request's route.
	BlockedTarget BlockReason = "target"
)

var (
	// ErrUnsanitised indicates a request's headers hadn't been sanitised.
	ErrUnsanitised = errors.New("request to upstream without sanitised headers blocked")
	// ErrTargetNotAllowed indicates a request's URL wasn't to an upstream of the request's route.
	ErrTargetNotAllowed = errors.New("request to non-upstream address blocked")
	// ErrMalformedTarget indicates a request's target wasn't just a path and optional query.
	ErrMalformedTarget = errors.New("request with malformed target refused")
)

// SECURITY INVARIANT: every request to an upstream is made with an upstreamTransport, which only
// sends sanitised requests to the upstreams of the route they were routed with, with a request
// target that is only a path and optional query.
type upstreamTransport struct {
	next    http.RoundTripper
	onBlock func(BlockReason)
}

// newUpstreamTransport creates the transport used for all requests to upstreams. If onBlock is
// non-nil it is called whenever a request or connection is refused because of a bug, rather than
// because of a malformed target.
func newUpstreamTransport(onBlock func(BlockReason)) *upstreamTransport {
	dialer := &AllowlistDialer{
		OnBlock: func() {
			if onBlock != nil {
				onBlock(BlockedDial)
			}
		},
	}
	return &upstreamTransport{
		onBlock: onBlock,
		next: &http.Transport{
			DialContext:         dialer.DialContext,
			ForceAttemptHTTP2:   false,
			DisableCompression:  true,
			MaxIdleConnsPerHost: 100,
			IdleConnTimeout:     90 * time.Second,
		},
	}
}

func (t *upstreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !isSanitised(req.Context()) {
		slog.Error("Blocked request to upstream without sanitised headers", "host", req.Host, "upstream", req.URL.Host)
		return nil, t.block(req, BlockedUnsanitised, ErrUnsanitised)
	}

	if req.URL.Scheme != "http" || !DecisionFromContext(req.Context()).allowsDial(req.URL.Host) {
		slog.Error(
			"Blocked request to an address that is not a configured upstream",
			"host", req.Host,
			"scheme", req.URL.Scheme,
			"upstream", req.URL.Host,
		)
		return nil, t.block(req, BlockedTarget, ErrTargetNotAllowed)
	}

	req = withASCIIQuery(req)

	// Targets come from clients and from redirects by error upstreams, so a bad one isn't a bug.
	if !hasSafeTarget(req) {
		closeBody(req)
		return nil, ErrMalformedTarget
	}

	return t.next.RoundTrip(req)
}

func (t *upstreamTransport) block(req *http.Request, reason BlockReason, err error) error {
	if t.onBlock != nil {
		t.onBlock(reason)
	}
	closeBody(req)
	return err
}

func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}

// withASCIIQuery returns the request with any non-ASCII bytes in its query percent-encoded, and everything else in the
// query as it was. The given request isn't modified.
func withASCIIQuery(req *http.Request) *http.Request {
	var query strings.Builder
	for i := range len(req.URL.RawQuery) {
		if c := req.URL.RawQuery[i]; c >= utf8.RuneSelf {
			fmt.Fprintf(&query, "%%%02X", c)
		} else {
			query.WriteByte(c)
		}
	}
	if query.Len() == len(req.URL.RawQuery) {
		return req
	}

	target := *req.URL
	target.RawQuery = query.String()
	encoded := req.WithContext(req.Context())
	encoded.URL = &target
	return encoded
}

// hasSafeTarget reports whether http.Transport will send the request with a target in origin-form,
// or "*" for an OPTIONS request.
func hasSafeTarget(req *http.Request) bool {
	// The transport sends a CONNECT request's host as its target if it has no path.
	if req.URL.Opaque != "" || req.URL.User != nil || req.Method == http.MethodConnect {
		return false
	}

	target := req.URL.RequestURI()
	if target == "*" {
		return req.Method == http.MethodOptions
	}
	if !strings.HasPrefix(target, "/") {
		return false
	}
	for i := range len(target) {
		if target[i] <= ' ' || target[i] > '~' || target[i] == '#' {
			return false
		}
	}
	return true
}

// ErrDialNotAllowed is returned by AllowlistDialer when asked to connect to an address its policy
// does not allow.
var ErrDialNotAllowed = errors.New("dial to non-upstream address blocked")

// AllowlistDialer only opens connections to the upstream chosen for a request, or to the
// on_error upstreams of its route, as given by the Decision the Router attaches to the request's
// context. It is a defence in depth against bugs that would otherwise let a client direct
// Centauri to connect to an arbitrary host: such attempts, and any dial without a decision to
// proxy in its context, are refused and logged as errors.
//
// The address is checked as given to the dialler, before any DNS resolution. Because the
// decision is made when the request arrives, a config reload while the request is in flight
// doesn't cause its dial to be refused.
type AllowlistDialer struct {
	Dialer net.Dialer
	// OnBlock, if non-nil, is called whenever a connection is refused.
	OnBlock func()
}

// DialContext connects to the given address if the decision in the context allows it.
// It satisfies the signature of http.Transport.DialContext.
func (d *AllowlistDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if !DecisionFromContext(ctx).allowsDial(addr) {
		slog.Error(
			"Blocked connection to an address that is not a configured upstream",
			"network", network,
			"address", addr,
		)
		if d.OnBlock != nil {
			d.OnBlock()
		}
		return nil, fmt.Errorf("%w: %s", ErrDialNotAllowed, addr)
	}
	return d.Dialer.DialContext(ctx, network, addr)
}

// normaliseAddress converts an address to the host:port form the config parser stores upstreams in.
func normaliseAddress(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = strings.TrimSuffix(strings.TrimPrefix(addr, "["), "]"), "80"
	}
	return net.JoinHostPort(strings.TrimSuffix(strings.ToLower(host), "."), port)
}
