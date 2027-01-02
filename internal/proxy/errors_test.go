package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestRewriter creates a Rewriter with a working error client.
func newTestRewriter() *Rewriter {
	return NewRewriter(nil, nil)
}

// newRoutedRequest creates a request as it might be sent to an upstream, after being routed using
// the given route.
func newRoutedRequest(t *testing.T, route *Route, method string) *http.Request {
	t.Helper()

	request, err := http.NewRequestWithContext(t.Context(), method, "http://upstream:8080/some/path?original=yes", nil)
	require.NoError(t, err)
	request = routedTo(request, route)
	request.Host = "example.com"
	request.Header.Set("X-Forwarded-Host", "example.com")
	return request
}

// newUpstreamResponse creates a response as it might be received from an upstream, for a request
// that was routed using the given route. Its body is "original body".
func newUpstreamResponse(t *testing.T, route *Route, method string, statusCode int) *http.Response {
	t.Helper()

	return &http.Response{
		Status:     "status",
		StatusCode: statusCode,
		Body:       io.NopCloser(bytes.NewBufferString("original body")),
		Header:     make(http.Header),
		Request:    newRoutedRequest(t, route, method),
	}
}

func Test_Rewriter_RewriteResponse_ReplacesErrorResponsesFromUpstream(t *testing.T) {
	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}))
	defer errorUpstream.Close()

	route := &Route{
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 404, Upstream: errorUpstream.Listener.Addr().String()},
		},
	}
	rewriter := newTestRewriter()
	response := newUpstreamResponse(t, route, http.MethodGet, 404)
	defer response.Body.Close()
	response.Header.Set("X-Original", "value")

	require.NoError(t, rewriter.RewriteResponse(response))

	// The status code from the original response is preserved; everything else comes from the
	// error upstream.
	assert.Equal(t, 404, response.StatusCode)
	assert.Equal(t, "application/json", response.Header.Get("Content-Type"))
	assert.Empty(t, response.Header.Get("X-Original"))

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.JSONEq(t, `{"error":"not found"}`, string(body))
}

func Test_Rewriter_RewriteResponse_KeepsAuthenticationChallenges(t *testing.T) {
	original := []string{`Negotiate`, `Basic realm="upstream"`}
	tests := []struct {
		name        string
		replacement []string
		expected    []string
	}{
		{
			name:     "error upstream sends none",
			expected: original,
		},
		{
			name:        "error upstream sends its own",
			replacement: []string{`Basic realm="errors"`},
			expected:    []string{`Basic realm="errors"`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, challenge := range tt.replacement {
					w.Header().Add("WWW-Authenticate", challenge)
				}
				_, _ = w.Write([]byte("replacement"))
			}))
			defer errorUpstream.Close()

			response := newUpstreamResponse(
				t,
				&Route{
					Upstreams: []Upstream{
						{Host: "upstream:8080"},
					},
					ErrorMappings: []ErrorMapping{
						{Status: 401, Upstream: errorUpstream.Listener.Addr().String()},
					},
				},
				http.MethodGet,
				401,
			)
			for _, challenge := range original {
				response.Header.Add("WWW-Authenticate", challenge)
			}

			require.NoError(t, newTestRewriter().RewriteResponse(response))
			defer response.Body.Close()

			assert.Equal(t, tt.expected, response.Header.Values("WWW-Authenticate"))
		})
	}
}

func Test_Rewriter_RewriteResponse_StripsHopByHopHeadersFromReplacement(t *testing.T) {
	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Keep-Alive", "timeout=5")
		w.Header().Set("Proxy-Connection", "keep-alive")
		w.Header().Set("Connection", "X-Hop")
		w.Header().Set("X-Hop", "value")
		w.Header().Set("X-Kept", "value")
		_, _ = w.Write([]byte("replacement"))
	}))
	defer errorUpstream.Close()

	route := &Route{
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 502, Upstream: errorUpstream.Listener.Addr().String()},
		},
	}
	rewriter := newTestRewriter()
	response := newUpstreamResponse(t, route, http.MethodGet, 502)
	defer response.Body.Close()

	require.NoError(t, rewriter.RewriteResponse(response))

	assert.Empty(t, response.Header.Get("Keep-Alive"))
	assert.Empty(t, response.Header.Get("Proxy-Connection"))
	assert.Empty(t, response.Header.Get("X-Hop"))
	assert.Equal(t, "value", response.Header.Get("X-Kept"))
}

func Test_Rewriter_RewriteResponse_AppliesHeaderRulesToReplacement(t *testing.T) {
	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("replacement"))
	}))
	defer errorUpstream.Close()

	route := &Route{
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 502, Upstream: errorUpstream.Listener.Addr().String()},
		},
		Headers: []Header{
			{Name: "X-Via", Value: "Centauri", Operation: HeaderOpAdd},
		},
	}
	rewriter := newTestRewriter()
	response := newUpstreamResponse(t, route, http.MethodGet, 502)
	defer response.Body.Close()

	require.NoError(t, rewriter.RewriteResponse(response))

	assert.Equal(t, []string{"Centauri"}, response.Header.Values("X-Via"))
}

func Test_Rewriter_RewriteResponse_RequestsOriginalPathAndQueryByDefault(t *testing.T) {
	var receivedPath, receivedQuery, receivedMethod, receivedHost string
	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath, receivedQuery, receivedMethod, receivedHost = r.URL.Path, r.URL.RawQuery, r.Method, r.Header.Get(
			"X-Forwarded-Host",
		)
		_, _ = w.Write([]byte("replacement"))
	}))
	defer errorUpstream.Close()

	route := &Route{
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 404, Upstream: errorUpstream.Listener.Addr().String()},
		},
	}
	rewriter := newTestRewriter()
	response := newUpstreamResponse(t, route, http.MethodPost, 404)
	defer response.Body.Close()

	require.NoError(t, rewriter.RewriteResponse(response))

	assert.Equal(t, "/some/path", receivedPath)
	assert.Equal(t, "original=yes", receivedQuery)
	assert.Equal(t, http.MethodGet, receivedMethod)
	assert.Equal(t, "example.com", receivedHost)
}

func Test_Rewriter_RewriteResponse_RequestsConfiguredPathAndQuery(t *testing.T) {
	var receivedPath, receivedQuery string
	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath, receivedQuery = r.URL.Path, r.URL.RawQuery
		_, _ = w.Write([]byte("replacement"))
	}))
	defer errorUpstream.Close()

	route := &Route{
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{{
			Status:   404,
			Upstream: errorUpstream.Listener.Addr().String(),
			Path:     "/error",
			RawQuery: "code=404",
		}},
	}
	rewriter := newTestRewriter()
	response := newUpstreamResponse(t, route, http.MethodGet, 404)
	defer response.Body.Close()

	require.NoError(t, rewriter.RewriteResponse(response))

	assert.Equal(t, "/error", receivedPath)
	assert.Equal(t, "code=404", receivedQuery)
}

func Test_Rewriter_RewriteResponse_DoesNothingForSuccessResponses(t *testing.T) {
	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("Error upstream should not have been contacted")
	}))
	defer errorUpstream.Close()

	route := &Route{
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 200, Upstream: errorUpstream.Listener.Addr().String()},
		},
	}
	rewriter := newTestRewriter()
	response := newUpstreamResponse(t, route, http.MethodGet, 200)
	defer response.Body.Close()

	require.NoError(t, rewriter.RewriteResponse(response))

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Equal(t, "original body", string(body))
}

func Test_Rewriter_RewriteResponse_DoesNothingWithoutMapping(t *testing.T) {
	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("Error upstream should not have been contacted")
	}))
	defer errorUpstream.Close()

	route := &Route{
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 502, Upstream: errorUpstream.Listener.Addr().String()},
		},
	}
	rewriter := newTestRewriter()
	response := newUpstreamResponse(t, route, http.MethodGet, 404)
	defer response.Body.Close()

	require.NoError(t, rewriter.RewriteResponse(response))

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Equal(t, "original body", string(body))
}

func Test_Rewriter_RewriteResponse_FallsBackWhenErrorUpstreamUnreachable(t *testing.T) {
	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	address := errorUpstream.Listener.Addr().String()
	errorUpstream.Close()

	route := &Route{
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 404, Upstream: address},
		},
	}
	rewriter := newTestRewriter()
	response := newUpstreamResponse(t, route, http.MethodGet, 404)
	defer response.Body.Close()

	require.NoError(t, rewriter.RewriteResponse(response))

	assert.Equal(t, 404, response.StatusCode)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Equal(t, "original body", string(body))
}

func Test_Rewriter_RewriteError_ServesFromErrorUpstream(t *testing.T) {
	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error":"down"}`))
	}))
	defer errorUpstream.Close()

	route := &Route{
		Domains: []string{"example.com"},
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 502, Upstream: errorUpstream.Listener.Addr().String()},
		},
		Headers: []Header{
			{Name: "X-Via", Value: "Centauri", Operation: HeaderOpAdd},
		},
	}
	rewriter := newTestRewriter()

	fallbackCalled := false
	handler := rewriter.RewriteError(func(w http.ResponseWriter, r *http.Request, err error) {
		fallbackCalled = true
	})

	recorder := httptest.NewRecorder()
	handler(recorder, newRoutedRequest(t, route, http.MethodGet), assert.AnError)

	assert.False(t, fallbackCalled)
	assert.Equal(t, http.StatusBadGateway, recorder.Code)
	assert.Equal(t, "application/json", recorder.Header().Get("Content-Type"))
	assert.Equal(t, "Centauri", recorder.Header().Get("X-Via"))
	assert.JSONEq(t, `{"error":"down"}`, recorder.Body.String())
}

func Test_Rewriter_RewriteError_FallsBackWithoutMapping(t *testing.T) {
	route := &Route{
		Domains: []string{"example.com"},
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		Headers: []Header{
			{Name: "X-Via", Value: "Centauri", Operation: HeaderOpAdd},
		},
	}
	rewriter := newTestRewriter()

	fallbackCalled := false
	handler := rewriter.RewriteError(func(w http.ResponseWriter, r *http.Request, err error) {
		fallbackCalled = true
		w.WriteHeader(http.StatusBadGateway)
	})

	recorder := httptest.NewRecorder()
	handler(recorder, newRoutedRequest(t, route, http.MethodGet), assert.AnError)

	assert.True(t, fallbackCalled)
	assert.Equal(t, http.StatusBadGateway, recorder.Code)
	assert.Equal(t, "Centauri", recorder.Header().Get("X-Via"))
}

func Test_Rewriter_RewriteError_FallsBackWhenErrorUpstreamUnreachable(t *testing.T) {
	errorUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	address := errorUpstream.Listener.Addr().String()
	errorUpstream.Close()

	route := &Route{
		Domains: []string{"example.com"},
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 502, Upstream: address},
		},
	}
	rewriter := newTestRewriter()

	fallbackCalled := false

	rewriter.RewriteError(func(w http.ResponseWriter, r *http.Request, err error) {
		fallbackCalled = true
	})(httptest.NewRecorder(), newRoutedRequest(t, route, http.MethodGet), assert.AnError)

	assert.True(t, fallbackCalled)
}

func Test_Rewriter_RewriteError_SkipsErrorUpstreamWhenClientCancelled(t *testing.T) {
	route := &Route{
		Domains: []string{"example.com"},
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 502, Upstream: "error:8080"},
		},
	}

	errorFetched := false
	rewriter := &Rewriter{
		errorClient: &http.Client{
			Transport: roundTripperFunc(
				func(*http.Request) (*http.Response, error) {
					errorFetched = true
					return nil, assert.AnError
				},
			),
		},
	}

	fallbackCalled := false
	handler := rewriter.RewriteError(
		func(w http.ResponseWriter, r *http.Request, err error) {
			fallbackCalled = true
		},
	)

	request := newRoutedRequest(t, route, http.MethodGet)
	ctx, cancel := context.WithCancel(request.Context())
	cancel()
	handler(httptest.NewRecorder(), request.WithContext(ctx), context.Canceled)

	assert.False(t, errorFetched)
	assert.True(t, fallbackCalled)
}

func Test_Rewriter_RewriteError_UsesErrorUpstreamForUpstreamTimeouts(t *testing.T) {
	errorUpstream := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("error page"))
			},
		),
	)
	defer errorUpstream.Close()

	route := &Route{
		Domains: []string{"example.com"},
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 502, Upstream: errorUpstream.Listener.Addr().String()},
		},
	}

	handler := newTestRewriter().RewriteError(
		func(w http.ResponseWriter, r *http.Request, err error) {
			t.Error("fallback should not be called")
		},
	)

	recorder := httptest.NewRecorder()
	handler(recorder, newRoutedRequest(t, route, http.MethodGet), context.DeadlineExceeded)

	assert.Equal(t, http.StatusBadGateway, recorder.Code)
	assert.Equal(t, "error page", recorder.Body.String())
}

// captureLogs redirects the default logger to the returned buffer for the duration of the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}

func Test_Rewriter_RewriteError_LogsReason(t *testing.T) {
	dial := func(err error) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: err}
	}

	tests := []struct {
		name   string
		err    error
		unsent bool
		reason string
	}{
		{
			name:   "unknown name",
			err:    dial(&net.DNSError{IsNotFound: true}),
			reason: "name resolution failed",
		},
		{
			name:   "slow name server",
			err:    dial(&net.DNSError{IsTimeout: true}),
			reason: "name resolution failed",
		},
		{
			name:   "refused",
			err:    dial(os.NewSyscallError("connect", syscall.ECONNREFUSED)),
			reason: "connection refused",
		},
		{
			name:   "dial timeout",
			err:    dial(os.ErrDeadlineExceeded),
			reason: "timed out",
		},
		{
			name:   "deadline",
			err:    context.DeadlineExceeded,
			reason: "timed out",
		},
		{
			name:   "unreachable",
			err:    dial(os.NewSyscallError("connect", syscall.EHOSTUNREACH)),
			reason: "connection failed",
		},
		{
			name:   "reset",
			err:    &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)},
			reason: "response failed",
		},
		{
			name:   "blocked dial",
			err:    fmt.Errorf("%w: other:80", ErrDialNotAllowed),
			reason: "request not sent",
		},
		{
			name:   "rejected by proxy",
			err:    errors.New("invalid protocol"),
			unsent: true,
			reason: "request not sent",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := captureLogs(t)
			request := newRoutedRequest(
				t,
				&Route{
					Domains: []string{"example.com"},
					Upstreams: []Upstream{
						{Host: "upstream:8080"},
					},
				},
				http.MethodGet,
			)
			if !tt.unsent {
				request = request.WithContext(withSanitised(request.Context()))
			}

			newTestRewriter().RewriteError(
				func(http.ResponseWriter, *http.Request, error) {},
			)(httptest.NewRecorder(), request, tt.err)

			var entry map[string]any
			require.NoError(t, json.Unmarshal(logs.Bytes(), &entry))
			assert.Equal(t, tt.reason, entry["reason"])
			assert.Equal(t, tt.err.Error(), entry["error"])
		})
	}
}

func Test_Rewriter_RewriteError_LogsRouteAndUpstreamOfDroppedResponse(t *testing.T) {
	logs := captureLogs(t)
	upstream := httptest.NewServer(
		http.HandlerFunc(
			func(http.ResponseWriter, *http.Request) {
				panic(http.ErrAbortHandler)
			},
		),
	)
	defer upstream.Close()
	address := upstream.Listener.Addr().String()

	manager := newTestManager(
		t,
		nil,
		&Route{
			Domains: []string{"example.com", "www.example.com"},
			Upstreams: []Upstream{
				{Host: address},
			},
		},
	)
	rewriter := newTestRewriter()
	reverseProxy := &httputil.ReverseProxy{
		Rewrite:      rewriter.RewriteRequest,
		ErrorHandler: rewriter.RewriteError(func(http.ResponseWriter, *http.Request, error) {}),
		Transport:    rewriter.Transport(),
	}
	NewRouter(manager, reverseProxy, http.NotFoundHandler()).ServeHTTP(
		httptest.NewRecorder(),
		httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://www.example.com/", nil),
	)

	var entry map[string]any
	require.NoError(t, json.Unmarshal(logs.Bytes(), &entry))
	assert.Equal(t, "www.example.com", entry["host"])
	assert.Equal(t, "example.com", entry["route"])
	assert.Equal(t, address, entry["upstream"])
	assert.Equal(t, "response failed", entry["reason"])
}

func Test_Rewriter_RewriteResponse_FollowsRedirectsOnSameUpstream(t *testing.T) {
	errorUpstream := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/final" {
					_, _ = w.Write([]byte("final page"))
					return
				}
				http.Redirect(w, r, "/final", http.StatusFound)
			},
		),
	)
	defer errorUpstream.Close()

	route := &Route{
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 502, Upstream: errorUpstream.Listener.Addr().String()},
		},
	}
	rewriter := newTestRewriter()
	response := newUpstreamResponse(t, route, http.MethodGet, 502)
	defer response.Body.Close()

	require.NoError(t, rewriter.RewriteResponse(response))

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Equal(t, "final page", string(body))
}

func Test_Rewriter_RewriteResponse_DoesNotFollowRedirectsToOtherHosts(t *testing.T) {
	otherHit := false
	other := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				otherHit = true
				_, _ = w.Write([]byte("other server"))
			},
		),
	)
	defer other.Close()

	errorUpstream := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, other.URL+"/final", http.StatusFound)
			},
		),
	)
	defer errorUpstream.Close()

	route := &Route{
		Upstreams: []Upstream{
			{Host: "upstream:8080"},
		},
		ErrorMappings: []ErrorMapping{
			{Status: 502, Upstream: errorUpstream.Listener.Addr().String()},
		},
	}
	rewriter := newTestRewriter()
	response := newUpstreamResponse(t, route, http.MethodGet, 502)
	defer response.Body.Close()

	require.NoError(t, rewriter.RewriteResponse(response))

	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Equal(t, "original body", string(body))
	assert.False(t, otherHit)
}
