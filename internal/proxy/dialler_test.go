package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func routedContext(ctx context.Context, route *Route) context.Context {
	return withDecision(ctx, &Decision{outcome: OutcomeProxy, route: route, upstream: route.Upstreams[0]})
}

func Test_AllowlistDialer_connectsToUpstreamOfRouteInContext(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()

	blocked := false
	dialer := &AllowlistDialer{OnBlock: func() { blocked = true }}

	conn, err := dialer.DialContext(
		routedContext(t.Context(), &Route{
			Upstreams: []Upstream{
				{Host: server.Listener.Addr().String()},
			},
		}),
		"tcp",
		server.Listener.Addr().String(),
	)
	require.NoError(t, err)
	_ = conn.Close()
	assert.False(t, blocked)
}

func Test_AllowlistDialer_refusesAddressesNotInRoute(t *testing.T) {
	hit := false
	server := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				hit = true
			},
		),
	)
	defer server.Close()

	blocked := 0
	dialer := &AllowlistDialer{OnBlock: func() { blocked++ }}
	client := &http.Client{
		Transport: &http.Transport{DialContext: dialer.DialContext},
	}

	request, err := http.NewRequestWithContext(
		routedContext(t.Context(), &Route{
			Upstreams: []Upstream{
				{Host: "upstream:8080"},
			},
		}),
		http.MethodGet,
		server.URL,
		nil,
	)
	require.NoError(t, err)
	response, err := client.Do(request)
	if response != nil {
		_ = response.Body.Close()
	}
	require.ErrorIs(t, err, ErrDialNotAllowed)
	assert.False(t, hit)
	assert.Equal(t, 1, blocked)
}

func Test_AllowlistDialer_refusesEverythingWithoutRoute(t *testing.T) {
	_, err := (&AllowlistDialer{}).DialContext(t.Context(), "tcp", "upstream:8080")
	require.ErrorIs(t, err, ErrDialNotAllowed)
}

func Test_AllowlistDialer_allowsRoutedRequestAfterUpstreamRemovedByReload(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()

	manager := NewManager(nil)
	manager.SetRoutes(
		t.Context(),
		[]*Route{
			{
				Domains: []string{"example.com"},
				Upstreams: []Upstream{
					{Host: server.Listener.Addr().String()},
				},
			},
		},
		nil,
	)

	request := routeRequest(
		t,
		manager,
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com/", nil),
	)
	proxyRequest := &httputil.ProxyRequest{In: request, Out: request.Clone(request.Context())}
	NewRewriter(nil, nil).RewriteRequest(proxyRequest)

	manager.SetRoutes(
		t.Context(),
		[]*Route{
			{
				Domains: []string{"example.com"},
				Upstreams: []Upstream{
					{Host: "other:8080"},
				},
			},
		},
		nil,
	)

	conn, err := (&AllowlistDialer{}).DialContext(proxyRequest.Out.Context(), "tcp", proxyRequest.Out.URL.Host)
	require.NoError(t, err)
	_ = conn.Close()
}

func Test_Decision_allowsDial(t *testing.T) {
	route := &Route{
		Upstreams: []Upstream{
			{Host: "app:8080"},
			{Host: "unchosen:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 502, Upstream: "errors.internal:80"},
			{Status: 404, Upstream: "[::1]:9000"},
		},
	}
	decision := &Decision{outcome: OutcomeProxy, route: route, upstream: route.Upstreams[0]}

	tests := []struct {
		addr    string
		allowed bool
	}{
		{"app:8080", true},
		{"APP:8080", true},
		{"app.:8080", true},
		{"app:8081", false},
		{"app:22", false},
		{"app", false},
		{"unchosen:8080", false},
		{"[::1]:9000", true},
		{"[::1]:9001", false},
		{"errors.internal:80", true},
		{"errors.internal", true},
		{"Errors.Internal.:80", true},
		{"errors.internal:443", false},
		{"other:8080", false},
	}
	for _, tt := range tests {
		t.Run(
			tt.addr,
			func(t *testing.T) {
				assert.Equal(t, tt.allowed, decision.allowsDial(tt.addr))
			},
		)
	}
}

func Test_Decision_allowsDial_refusesIfNotProxying(t *testing.T) {
	route := &Route{
		Upstreams: []Upstream{
			{Host: "app:8080"},
		},
	}
	for _, outcome := range []Outcome{OutcomeUnrouted, OutcomeRedirect, OutcomeMalformed} {
		decision := &Decision{outcome: outcome, route: route, upstream: route.Upstreams[0]}
		assert.False(t, decision.allowsDial("app:8080"))
	}
	assert.False(t, (*Decision)(nil).allowsDial("app:8080"))
}

func Test_upstreamTransport_refusesUnsanitisedRequests(t *testing.T) {
	var hit atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit.Store(true) }))
	defer server.Close()

	var blocked []BlockReason
	transport := newUpstreamTransport(func(reason BlockReason) { blocked = append(blocked, reason) })

	route := &Route{
		Upstreams: []Upstream{
			{Host: server.Listener.Addr().String()},
		},
	}
	request, err := http.NewRequestWithContext(routedContext(t.Context(), route), http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	response, err := transport.RoundTrip(request)
	if response != nil {
		_ = response.Body.Close()
	}
	require.ErrorIs(t, err, ErrUnsanitised)
	assert.Nil(t, response)
	assert.False(t, hit.Load())
	assert.Equal(t, []BlockReason{BlockedUnsanitised}, blocked)
}

func Test_upstreamTransport_sendsSanitisedRequestsToUpstream(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()

	transport := newUpstreamTransport(nil)

	route := &Route{
		Upstreams: []Upstream{
			{Host: server.Listener.Addr().String()},
		},
	}
	request, err := http.NewRequestWithContext(
		withSanitised(routedContext(t.Context(), route)),
		http.MethodGet,
		server.URL,
		nil,
	)
	require.NoError(t, err)

	response, err := transport.RoundTrip(request)
	require.NoError(t, err)
	_ = response.Body.Close()
	assert.Equal(t, http.StatusOK, response.StatusCode)
}

// sanitisedRequest creates a GET request for target, routed with route and marked as sanitised.
func sanitisedRequest(t *testing.T, route *Route, target string) *http.Request {
	request, err := http.NewRequestWithContext(
		withSanitised(routedContext(t.Context(), route)),
		http.MethodGet,
		target,
		nil,
	)
	require.NoError(t, err)
	return request
}

func Test_upstreamTransport_refusesRequestsNotToRoutesUpstream(t *testing.T) {
	var blocked []BlockReason
	transport := newUpstreamTransport(func(reason BlockReason) { blocked = append(blocked, reason) })

	route := &Route{
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
	}
	for _, target := range []string{
		"http://other:8080/",
		"https://upstream:8080/",
	} {
		response, err := transport.RoundTrip(sanitisedRequest(t, route, target))
		if response != nil {
			_ = response.Body.Close()
		}
		require.ErrorIs(t, err, ErrTargetNotAllowed, target)
	}
	assert.Equal(t, []BlockReason{BlockedTarget, BlockedTarget}, blocked)
}

func Test_upstreamTransport_onlySendsSafeTargets(t *testing.T) {
	tests := []struct {
		name   string
		method string
		url    url.URL
		sent   bool
	}{
		{
			"path",
			http.MethodGet,
			url.URL{Path: "/a/b"},
			true,
		},
		{
			"empty path",
			http.MethodGet,
			url.URL{},
			true,
		},
		{
			"path with two leading slashes",
			http.MethodGet,
			url.URL{Path: "//a/b"},
			true,
		},
		{
			"escaped path",
			http.MethodGet,
			url.URL{Path: "/a b", RawPath: "/a%20b"},
			true,
		},
		{
			"path that needs escaping",
			http.MethodGet,
			url.URL{Path: "/é #"},
			true,
		},
		{
			"query",
			http.MethodPost,
			url.URL{Path: "/", RawQuery: "a=b%20c&d=[e|f]&g=http://example.net/?h"},
			true,
		},
		{
			"empty query",
			http.MethodGet,
			url.URL{Path: "/", ForceQuery: true},
			true,
		},
		{
			"OPTIONS *",
			http.MethodOptions,
			url.URL{Path: "*"},
			true,
		},

		{
			"GET *",
			http.MethodGet,
			url.URL{Path: "*"},
			false,
		},
		{
			"relative path",
			http.MethodGet,
			url.URL{Path: "a/b"},
			false,
		},
		{
			"opaque absolute-form",
			http.MethodGet,
			url.URL{Opaque: "http://other.example/"},
			false,
		},
		{
			"opaque authority",
			http.MethodGet,
			url.URL{Opaque: "//other.example/"},
			false,
		},
		{
			"opaque path",
			http.MethodGet,
			url.URL{Opaque: "/a"},
			false,
		},
		{
			"userinfo",
			http.MethodGet,
			url.URL{User: url.User("user"), Path: "/"},
			false,
		},
		{
			"CONNECT",
			http.MethodConnect,
			url.URL{},
			false,
		},
		{
			"CONNECT with a path",
			http.MethodConnect,
			url.URL{Path: "/"},
			false,
		},
		{
			"space in query",
			http.MethodGet,
			url.URL{Path: "/", RawQuery: "a HTTP/1.0"},
			false,
		},
		{
			"line break in query",
			http.MethodGet,
			url.URL{Path: "/", RawQuery: "a\r\nX-Real-IP: 1.3.3.7"},
			false,
		},
		{
			"space and non-ASCII in query",
			http.MethodGet,
			url.URL{Path: "/", RawQuery: "é HTTP/1.0"},
			false,
		},
		{
			"opaque with non-ASCII query",
			http.MethodGet,
			url.URL{Opaque: "//other.example/", RawQuery: "é"},
			false,
		},
		{
			"fragment in query",
			http.MethodGet,
			url.URL{Path: "/", RawQuery: "a#b"},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sent := false
			transport := &upstreamTransport{
				next: roundTripperFunc(func(*http.Request) (*http.Response, error) {
					sent = true
					return &http.Response{Body: http.NoBody}, nil
				}),
				onBlock: func(reason BlockReason) { t.Errorf("malformed target counted as blocked: %s", reason) },
			}

			request := sanitisedRequest(
				t,
				&Route{
					Upstreams: []Upstream{
						{Host: "upstream:8080"},
					},
				},
				"http://upstream:8080/",
			)
			request.Method = tt.method
			request.URL = &tt.url
			request.URL.Scheme = "http"
			request.URL.Host = "upstream:8080"

			response, err := transport.RoundTrip(request)
			if response != nil {
				_ = response.Body.Close()
			}
			assert.Equal(t, tt.sent, sent)
			if tt.sent {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrMalformedTarget)
			}
		})
	}
}

func Test_upstreamTransport_encodesNonASCIIQueries(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  string
	}{
		{
			"UTF-8",
			"q=café",
			"q=caf%C3%A9",
		},
		{
			"invalid UTF-8",
			"a\xa0HTTP/1.0",
			"a%A0HTTP/1.0",
		},
		{
			"everything else is kept",
			"b=é&a=%c3%A9&b=+%20&&=;c=%zz&a=[|]\"<>\\^`{}/?:@!$'()*,~",
			"b=%C3%A9&a=%c3%A9&b=+%20&&=;c=%zz&a=[|]\"<>\\^`{}/?:@!$'()*,~",
		},
		{
			"ASCII",
			"b=2&a=%c3%A9&b=1",
			"b=2&a=%c3%A9&b=1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sent := ""
			transport := &upstreamTransport{
				next: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
					sent = req.URL.RequestURI()
					return &http.Response{Body: http.NoBody}, nil
				}),
			}
			request := sanitisedRequest(
				t,
				&Route{
					Upstreams: []Upstream{
						{Host: "upstream:8080"},
					},
				},
				"http://upstream:8080/s",
			)
			request.URL.RawQuery = tt.query

			response, err := transport.RoundTrip(request)
			require.NoError(t, err)
			_ = response.Body.Close()
			assert.Equal(t, "/s?"+tt.want, sent)
			assert.Equal(t, tt.query, request.URL.RawQuery, "caller's request was modified")
		})
	}
}

func Test_Rewriter_RewriteResponse_EncodesNonASCIIQueriesToErrorUpstreams(t *testing.T) {
	received := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.RequestURI
		if r.URL.Path == "/error" {
			w.Header().Set("Location", "/page?to=é")
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("error page"))
	}))
	defer server.Close()

	response := newUpstreamResponse(
		t,
		&Route{
			Domains: []string{"example.com"},
			Upstreams: []Upstream{
				{Host: "upstream:8080"},
			},
			ErrorMappings: []ErrorMapping{
				{
					Status:   http.StatusNotFound,
					Upstream: server.Listener.Addr().String(),
					Path:     "/error",
					RawQuery: "from=é",
				},
			},
		},
		http.MethodGet,
		http.StatusNotFound,
	)
	require.NoError(t, newTestRewriter().RewriteResponse(response))
	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Equal(t, "error page", string(body))
	require.Len(t, received, 2)
	assert.Equal(t, "/error?from=%C3%A9", <-received)
	assert.Equal(t, "/page?to=%C3%A9", <-received)
}

func Test_upstreamTransport_refusesPooledConnectionsToOtherRoutesUpstreams(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer server.Close()

	var blocked []BlockReason
	transport := newUpstreamTransport(func(reason BlockReason) { blocked = append(blocked, reason) })

	response, err := transport.RoundTrip(
		sanitisedRequest(
			t,
			&Route{
				Upstreams: []Upstream{
					{Host: server.Listener.Addr().String()},
				},
			},
			server.URL,
		),
	)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()

	response, err = transport.RoundTrip(
		sanitisedRequest(
			t,
			&Route{
				Upstreams: []Upstream{
					{Host: "other.invalid:80"},
				},
			},
			server.URL,
		),
	)
	if response != nil {
		_ = response.Body.Close()
	}

	require.ErrorIs(t, err, ErrTargetNotAllowed)
	assert.Equal(t, int32(1), hits.Load())
	assert.Equal(t, []BlockReason{BlockedTarget}, blocked)
}

func Test_Rewriter_errorClientUsesUpstreamTransport(t *testing.T) {
	rewriter := NewRewriter(nil, nil)
	assert.Same(t, rewriter.Transport(), rewriter.errorClient.Transport)
}
