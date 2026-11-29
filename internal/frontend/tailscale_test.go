//go:build !notailscale

package frontend

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"chameth.com/centauri/v2/internal/proxy"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Tailscale_errorsOnUnknownMode(t *testing.T) {
	ctx := newTestContext(t)

	frontend, err := NewTailscale(TailscaleOptions{Mode: "ftp"})
	require.NoError(t, err)

	err = frontend.Serve(ctx)
	assert.ErrorContains(t, err, "unknown value for tailscale mode")
}

func Test_Tailscale_UsesCertificatesDependsOnMode(t *testing.T) {
	httpFrontend, err := NewTailscale(TailscaleOptions{Mode: "http"})
	require.NoError(t, err)
	assert.False(t, httpFrontend.UsesCertificates())

	httpsFrontend, err := NewTailscale(TailscaleOptions{Mode: "https"})
	require.NoError(t, err)
	assert.True(t, httpsFrontend.UsesCertificates())
}

func Test_protectCrossOrigin(t *testing.T) {
	tests := []struct {
		name    string
		method  string
		headers map[string]string
		allowed bool
	}{
		{
			"cross-site POST",
			http.MethodPost,
			map[string]string{"Sec-Fetch-Site": "cross-site"},
			false,
		},
		{
			"POST from another origin",
			http.MethodPost,
			map[string]string{"Origin": "https://attacker.example"},
			false,
		},
		{
			"same-origin POST",
			http.MethodPost,
			map[string]string{"Sec-Fetch-Site": "same-origin"},
			true,
		},
		{
			"cross-site GET",
			http.MethodGet,
			map[string]string{"Sec-Fetch-Site": "cross-site"},
			true,
		},
		{
			"POST without browser headers",
			http.MethodPost,
			nil,
			true,
		},
		{
			"POST from a trusted origin",
			http.MethodPost,
			map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://trusted.example"},
			true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reached := false
			upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				reached = true
			}))
			defer upstream.Close()

			handler, err := protectCrossOrigin(
				newTestContext(t, &proxy.Route{
					Domains: []string{"example.com"},
					Upstreams: []proxy.Upstream{
						{Host: upstream.Listener.Addr().String()},
					},
				}).createProxy(),
				[]string{"https://trusted.example"},
			)
			require.NoError(t, err)

			request := httptest.NewRequestWithContext(t.Context(), tt.method, "http://example.com/", nil)
			for name, value := range tt.headers {
				request.Header.Set(name, value)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)

			assert.Equal(t, tt.allowed, reached)
			if !tt.allowed {
				assert.Equal(t, http.StatusForbidden, recorder.Code)
			}
		})
	}
}

func Test_protectCrossOrigin_rejectsInvalidTrustedOrigins(t *testing.T) {
	_, err := protectCrossOrigin(http.NotFoundHandler(), []string{"not an origin"})
	assert.ErrorContains(t, err, "invalid tailscale trusted origin")
}
