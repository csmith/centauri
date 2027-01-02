package frontend

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"chameth.com/centauri/v2/internal/metrics"
	"chameth.com/centauri/v2/internal/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestContext creates a Context backed by a manager without a certificate provider, and installs the
// given routes.
func newTestContext(t *testing.T, routes ...*proxy.Route) *Context {
	t.Helper()

	manager := proxy.NewManager(nil)
	manager.SetRoutes(t.Context(), routes, nil)

	return &Context{
		Manager:  manager,
		Rewriter: proxy.NewRewriter(nil, nil),
		Recorder: metrics.NewRecorder(),
		ErrChan:  make(chan error, 1),
	}
}

func Test_Context_CreateProxy_proxiesToUpstream(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Hello from upstream, you asked for %s", r.URL.Path)
	}))
	defer upstream.Close()

	proxyServer := httptest.NewServer(
		newTestContext(t, &proxy.Route{
			Domains: []string{"example.com"},
			Upstreams: []proxy.Upstream{
				{Host: upstream.Listener.Addr().String()},
			},
		}).createProxy(),
	)
	defer proxyServer.Close()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyServer.URL+"/foo/bar", nil)
	require.NoError(t, err)
	request.Host = "example.com"

	response, err := proxyServer.Client().Do(request)
	require.NoError(t, err)
	defer response.Body.Close()

	assert.Equal(t, http.StatusOK, response.StatusCode)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Equal(t, "Hello from upstream, you asked for /foo/bar", string(body))
}

func Test_Context_CreateProxy_returnsBadGatewayWhenUpstreamUnreachable(t *testing.T) {

	proxyServer := httptest.NewServer(
		newTestContext(t, &proxy.Route{
			Domains: []string{"example.com"},
			Upstreams: []proxy.Upstream{
				{Host: "127.0.0.1:1"},
			},
		}).createProxy(),
	)
	defer proxyServer.Close()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyServer.URL, nil)
	require.NoError(t, err)
	request.Host = "example.com"

	response, err := proxyServer.Client().Do(request)
	require.NoError(t, err)
	defer response.Body.Close()

	assert.Equal(t, http.StatusBadGateway, response.StatusCode)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Contains(t, string(body), "The server was unable to complete your request")
}

func Test_Context_CreateProxy_servesErrorPageFromUpstreamWhenUpstreamUnreachable(t *testing.T) {
	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error":"unavailable"}`))
	}))
	defer errorUpstream.Close()

	proxyServer := httptest.NewServer(
		newTestContext(t, &proxy.Route{
			Domains: []string{"example.com"},
			Upstreams: []proxy.Upstream{
				{Host: "127.0.0.1:1"},
			},
			ErrorMappings: []proxy.ErrorMapping{
				{Status: http.StatusBadGateway, Upstream: errorUpstream.Listener.Addr().String()},
			},
		}).createProxy(),
	)
	defer proxyServer.Close()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyServer.URL+"/widgets/3", nil)
	require.NoError(t, err)
	request.Host = "example.com"

	response, err := proxyServer.Client().Do(request)
	require.NoError(t, err)
	defer response.Body.Close()

	assert.Equal(t, http.StatusBadGateway, response.StatusCode)
	assert.Equal(t, "application/json", response.Header.Get("Content-Type"))
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.JSONEq(t, `{"error":"unavailable"}`, string(body))
}

func Test_Context_CreateProxy_servesErrorPageFromUpstreamForUpstreamErrorStatuses(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer upstream.Close()

	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/widgets/3", r.URL.Path)
		_, _ = w.Write([]byte("nicer not found page"))
	}))
	defer errorUpstream.Close()

	proxyServer := httptest.NewServer(
		newTestContext(t, &proxy.Route{
			Domains: []string{"example.com"},
			Upstreams: []proxy.Upstream{
				{Host: upstream.Listener.Addr().String()},
			},
			ErrorMappings: []proxy.ErrorMapping{
				{Status: http.StatusNotFound, Upstream: errorUpstream.Listener.Addr().String()},
			},
		}).createProxy(),
	)
	defer proxyServer.Close()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyServer.URL+"/widgets/3", nil)
	require.NoError(t, err)
	request.Host = "example.com"

	response, err := proxyServer.Client().Do(request)
	require.NoError(t, err)
	defer response.Body.Close()

	assert.Equal(t, http.StatusNotFound, response.StatusCode)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Equal(t, "nicer not found page", string(body))
}

func Test_Context_CreateProxy_fallsBackToDefaultPageWhenErrorUpstreamUnreachable(t *testing.T) {
	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	address := errorUpstream.Listener.Addr().String()
	errorUpstream.Close()

	proxyServer := httptest.NewServer(
		newTestContext(t, &proxy.Route{
			Domains: []string{"example.com"},
			Upstreams: []proxy.Upstream{
				{Host: "127.0.0.1:1"},
			},
			ErrorMappings: []proxy.ErrorMapping{
				{Status: http.StatusBadGateway, Upstream: address},
			},
		}).createProxy(),
	)
	defer proxyServer.Close()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyServer.URL, nil)
	require.NoError(t, err)
	request.Host = "example.com"

	response, err := proxyServer.Client().Do(request)
	require.NoError(t, err)
	defer response.Body.Close()

	assert.Equal(t, http.StatusBadGateway, response.StatusCode)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Contains(t, string(body), "The server was unable to complete your request")
}

func Test_Context_CreateProxy_ignoresRequestsCancelledByClient(t *testing.T) {
	arrived := make(chan struct{})
	upstream := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				close(arrived)
				<-r.Context().Done()
			},
		),
	)
	defer upstream.Close()

	var errorFetches atomic.Int32
	errorUpstream := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				errorFetches.Add(1)
			},
		),
	)
	defer errorUpstream.Close()

	ctx := newTestContext(
		t,
		&proxy.Route{
			Domains: []string{"example.com"},
			Upstreams: []proxy.Upstream{
				{Host: upstream.Listener.Addr().String()},
			},
			ErrorMappings: []proxy.ErrorMapping{
				{Status: http.StatusBadGateway, Upstream: errorUpstream.Listener.Addr().String()},
			},
		},
	)

	proxyServer := httptest.NewServer(ctx.createProxy())

	requestContext, cancel := context.WithCancel(t.Context())
	request, err := http.NewRequestWithContext(requestContext, http.MethodGet, proxyServer.URL, nil)
	require.NoError(t, err)
	request.Host = "example.com"

	done := make(chan error)
	go func() {
		response, err := proxyServer.Client().Do(request)
		if err == nil {
			_ = response.Body.Close()
		}
		done <- err
	}()

	<-arrived
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)

	// Close waits for the proxy to finish handling the request.
	proxyServer.Close()

	scrape := httptest.NewRecorder()
	ctx.Recorder.Handler().
		ServeHTTP(scrape, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	assert.NotContains(t, scrape.Body.String(), "centauri_response_total{")
	assert.Zero(t, errorFetches.Load())
}

// newUpgradingProxy starts a proxy for example.com in front of an upstream that sends the headers
// of each request it receives to the returned channel, then switches to the given protocol whether
// or not it was asked to, and echoes whatever is sent afterwards.
func newUpgradingProxy(t *testing.T, protocol string) (*httptest.Server, <-chan http.Header) {
	headers := make(chan http.Header, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Clone()
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = fmt.Fprintf(
			buf,
			"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n",
			protocol,
		)
		_ = buf.Flush()
		_, _ = io.Copy(conn, buf)
	}))
	t.Cleanup(upstream.Close)

	proxyServer := httptest.NewServer(
		newTestContext(t, &proxy.Route{
			Domains: []string{"example.com"},
			Upstreams: []proxy.Upstream{
				{Host: upstream.Listener.Addr().String()},
			},
		}).createProxy(),
	)
	t.Cleanup(proxyServer.Close)
	return proxyServer, headers
}

// sendUpgrade sends a raw request for example.com with the given extra headers to the proxy, and
// returns its response along with the connection to continue using.
func sendUpgrade(
	t *testing.T,
	proxyServer *httptest.Server,
	headers ...string,
) (*http.Response, net.Conn, *bufio.Reader) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(t.Context(), "tcp", proxyServer.Listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	_, err = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n%s\r\n\r\n", strings.Join(headers, "\r\n"))
	require.NoError(t, err)

	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	return response, conn, reader
}

func Test_Context_CreateProxy_sendsOnlySafeTargetsToUpstream(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		headers  string
		status   int
		received string
	}{
		{
			"origin-form",
			"/a%20b?c=%20d",
			"",
			http.StatusOK,
			"/a%20b?c=%20d",
		},
		{
			"non-ASCII query",
			"/s?q=café",
			"",
			http.StatusOK,
			"/s?q=caf%C3%A9",
		},
		{
			"absolute-form",
			"http://example.com/a?b",
			"",
			http.StatusOK,
			"/a?b",
		},
		{
			"opaque",
			"x:http://internal.example.com/secret",
			"",
			http.StatusBadRequest,
			"",
		},
		{
			"opaque with upgrade",
			"x:http://internal.example.com/secret",
			"Connection: Upgrade\r\nUpgrade: websocket\r\n",
			http.StatusBadRequest,
			"",
		},
		{
			"userinfo",
			"http://a:b@example.com/",
			"",
			http.StatusBadRequest,
			"",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			received := make(chan string, 2)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received <- r.RequestURI
			}))
			defer upstream.Close()

			var blocked atomic.Int32
			fc := newTestContext(t, &proxy.Route{
				Domains: []string{"example.com"},
				Upstreams: []proxy.Upstream{
					{Host: upstream.Listener.Addr().String()},
				},
				ErrorMappings: []proxy.ErrorMapping{
					{Status: http.StatusBadGateway, Upstream: upstream.Listener.Addr().String(), Path: "/error"},
				},
			})
			fc.Rewriter = proxy.NewRewriter(nil, func(proxy.BlockReason) { blocked.Add(1) })
			proxyServer := httptest.NewServer(fc.createProxy())
			defer proxyServer.Close()

			conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", proxyServer.Listener.Addr().String())
			require.NoError(t, err)
			defer conn.Close()
			_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: example.com\r\n%s\r\n", tt.target, tt.headers)
			require.NoError(t, err)
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			require.NoError(t, err)
			defer response.Body.Close()

			assert.Equal(t, tt.status, response.StatusCode)
			assert.Zero(t, blocked.Load())
			if tt.received == "" {
				assert.Empty(t, received)
			} else {
				assert.Equal(t, tt.received, <-received)
			}
		})
	}
}

func Test_Context_CreateProxy_validatesHosts(t *testing.T) {
	tests := []struct {
		host   string
		status int
	}{
		{"Example.COM.:8443", http.StatusOK},
		{"[::1]:8443", http.StatusOK},
		{"example.com:443,evil.example", http.StatusBadRequest},
		{"unknown.example:443,evil.example", http.StatusBadRequest},
	}
	for _, protocol := range []string{"HTTP/1.1", "HTTP/2.0"} {
		for _, tt := range tests {
			t.Run(protocol+" "+tt.host, func(t *testing.T) {
				type hosts struct{ host, forwarded string }
				received := make(chan hosts, 2)
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					received <- hosts{r.Host, r.Header.Get("X-Forwarded-Host")}
				}))
				defer upstream.Close()

				var blocked atomic.Int32
				route := &proxy.Route{
					Domains: []string{"example.com"},
					Upstreams: []proxy.Upstream{
						{Host: upstream.Listener.Addr().String()},
					},
					ErrorMappings: []proxy.ErrorMapping{
						{Status: http.StatusBadRequest, Upstream: upstream.Listener.Addr().String()},
					},
				}
				fc := newTestContext(t)
				fc.Manager.SetRoutes(t.Context(), []*proxy.Route{route}, route)
				fc.Rewriter = proxy.NewRewriter(nil, func(proxy.BlockReason) { blocked.Add(1) })

				proxyServer := httptest.NewUnstartedServer(fc.createProxy())
				proxyServer.EnableHTTP2 = protocol == "HTTP/2.0"
				proxyServer.StartTLS()
				defer proxyServer.Close()

				request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyServer.URL, nil)
				require.NoError(t, err)
				request.Host = tt.host
				response, err := proxyServer.Client().Do(request)
				require.NoError(t, err)
				defer response.Body.Close()

				assert.Equal(t, protocol, response.Proto)
				assert.Equal(t, tt.status, response.StatusCode)
				assert.Zero(t, blocked.Load())
				if tt.status == http.StatusOK {
					assert.Equal(t, hosts{tt.host, tt.host}, <-received)
				} else {
					assert.Empty(t, received)
				}
			})
		}
	}
}

func Test_Context_CreateProxy_doesNotUpgradeToH2C(t *testing.T) {
	proxyServer, headers := newUpgradingProxy(t, "h2c")

	response, _, _ := sendUpgrade(
		t,
		proxyServer,
		"Connection: Upgrade",
		"Upgrade: h2c",
		"HTTP2-Settings: AAMAAABkAAQAAP__",
	)
	defer response.Body.Close()

	received := <-headers
	assert.Empty(t, received.Values("Upgrade"))
	assert.Empty(t, received.Values("HTTP2-Settings"))
	assert.Empty(t, received.Values("Connection"))
	assert.Equal(t, http.StatusBadGateway, response.StatusCode)
}

func Test_Context_CreateProxy_tunnelsWebSocketUpgrades(t *testing.T) {
	proxyServer, headers := newUpgradingProxy(t, "websocket")

	response, conn, reader := sendUpgrade(t, proxyServer, "Connection: Upgrade", "Upgrade: websocket")
	defer response.Body.Close()
	assert.Equal(t, "websocket", (<-headers).Get("Upgrade"))
	require.Equal(t, http.StatusSwitchingProtocols, response.StatusCode)

	_, err := conn.Write([]byte("ping"))
	require.NoError(t, err)
	echoed := make([]byte, 4)
	_, err = io.ReadFull(reader, echoed)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(echoed))
}

func Test_Context_CreateProxy_redirectsSecondaryDomainsToPrimary(t *testing.T) {

	proxyServer := httptest.NewServer(
		newTestContext(t, &proxy.Route{
			Domains: []string{"example.com", "www.example.com"},
			Upstreams: []proxy.Upstream{
				{Host: "127.0.0.1:1"},
			},
			RedirectToPrimary: true,
		}).createProxy(),
	)
	defer proxyServer.Close()

	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxyServer.URL+"/foo?a=b", nil)
	require.NoError(t, err)
	request.Host = "www.example.com"

	response, err := client.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()

	assert.Equal(t, http.StatusPermanentRedirect, response.StatusCode)
	assert.Equal(t, "http://example.com/foo?a=b", response.Header.Get("Location"))
}

func Test_Context_CreateRedirector_redirectsToHttps(t *testing.T) {

	redirector := httptest.NewServer(newTestContext(t).createRedirector())
	defer redirector.Close()

	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, redirector.URL+"/foo?a=b", nil)
	require.NoError(t, err)
	request.Host = "example.com"

	response, err := client.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()

	assert.Equal(t, http.StatusPermanentRedirect, response.StatusCode)
	assert.Equal(t, "https://example.com/foo?a=b", response.Header.Get("Location"))
}

func Test_Context_CreateTLSConfig(t *testing.T) {
	cfg := newTestContext(t).createTLSConfig()

	assert.Equal(t, uint16(tls.VersionTLS12), cfg.MinVersion)
	assert.Equal(t, []string{"h2", "http/1.1"}, cfg.NextProtos)
	assert.NotNil(t, cfg.GetCertificate)
	assert.Contains(t, cfg.CurvePreferences, tls.X25519MLKEM768)
	assert.Len(t, cfg.CipherSuites, 6)
}

func Test_Server_servesRequestsAndStopsGracefully(t *testing.T) {
	errChan := make(chan error, 1)
	server := NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, "Hello")
			},
		),
		errChan,
		0,
	)

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go server.Start(listener)

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+listener.Addr().String(), nil)
	require.NoError(t, err)
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	assert.Equal(t, http.StatusOK, response.StatusCode)

	server.Stop(t.Context())

	select {
	case err := <-errChan:
		t.Fatalf("Unexpected error from server: %v", err)
	case <-time.After(100 * time.Millisecond):
		// No error reported; graceful stop is treated as ErrServerClosed
	}
}

func Test_Server_closesIdleConnections(t *testing.T) {
	errChan := make(chan error, 1)
	server := NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		errChan,
		100*time.Millisecond,
	)

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go server.Start(listener)
	defer server.Stop(t.Context())

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()

	_, err = fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	require.NoError(t, err)

	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	_, err = reader.ReadByte()
	assert.ErrorIs(t, err, io.EOF)
}

func Test_Server_reportsServeErrors(t *testing.T) {
	errChan := make(chan error, 1)
	server := NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), errChan, 0)

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	// Closing the listener underneath the server causes Serve to fail
	listener.Close()
	go server.Start(listener)

	select {
	case err := <-errChan:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Timeout waiting for serve error")
	}
}

func Test_handleError(t *testing.T) {
	recorder := httptest.NewRecorder()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com", nil)
	require.NoError(t, err)

	handleError(recorder, request, assert.AnError)

	assert.Equal(t, http.StatusBadGateway, recorder.Code)
	assert.Contains(t, recorder.Body.String(), "<h1>Bad Gateway</h1>")
}

func Test_bufferPool(t *testing.T) {
	pool := newBufferPool()

	buffer := pool.Get()
	assert.Len(t, buffer, 32*1024)

	pool.Put(buffer)
	assert.NotPanics(t, func() {
		pool.Get()
	})
}
