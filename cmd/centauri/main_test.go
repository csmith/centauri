//go:build integration

package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"chameth.com/centauri/v2/cmd/centauri/testdata"
	"chameth.com/centauri/v2/internal/frontend"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Run_ErrorsIfFrontendUndefined(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{"FRONTEND": "not-good"})

	assert.ErrorContains(t, err, "unknown frontend: not-good")
}

func Test_Run_ErrorsIfConfigSourceUndefined(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{"CONFIG_SOURCE": "invalid"})

	require.ErrorContains(t, err, "invalid config source specified")
	assert.ErrorContains(t, err, "unknown config source: invalid")
}

func Test_Run_ErrorsIfCertificateStoreTypeUndefined(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{"CERTIFICATE_STORE_TYPE": "invalid"})

	require.ErrorContains(t, err, "error creating certificate providers")
	assert.ErrorContains(t, err, "unknown certificate store: invalid")
}

func Test_Run_ErrorsIfNetworkConfigSourceWithoutAddress(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{"CONFIG_SOURCE": "network"})

	require.ErrorContains(t, err, "failed to start config source")
	assert.ErrorContains(t, err, "address must be specified")
}

func Test_Run_NetworkConfigSource_AppliesUpdates(t *testing.T) {
	upstream1 := startStaticServer(t)
	upstream2 := startStaticServer(t)

	configListener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer configListener.Close()

	configUpdateChan := make(chan []byte, 1)
	configServerDone := make(chan struct{})
	go func() {
		defer close(configServerDone)
		conn, err := configListener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		initialConfig := []byte("route example.com\n    upstream " + upstream1 + "\n")
		require.NoError(t, sendNetworkConfig(conn, initialConfig))

		newConfig := <-configUpdateChan
		require.NoError(t, sendNetworkConfig(conn, newConfig))

		<-configUpdateChan
	}()

	c := startCentauri(t, map[string]string{
		"CONFIG_SOURCE":          "network",
		"CONFIG_NETWORK_ADDRESS": configListener.Addr().String(),
		"PROVIDER":               "selfsigned",
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	assert.Contains(t, string(b), "This is the upstream on "+upstream1)

	configUpdateChan <- []byte("route example.com\n    upstream " + upstream2 + "\n")

	waitFor(t, "the updated route", func() bool {
		res, err := proxyGet(c.httpsPort, "https://example.com/test")
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, res.StatusCode)

		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if strings.Contains(string(b), "This is the upstream on "+upstream1) {
			return false
		}
		assert.Contains(t, string(b), "This is the upstream on "+upstream2)
		return true
	})

	c.stop(t)
	close(configUpdateChan)
	<-configServerDone
}

func Test_Run_ErrorsIfConfigNotFound(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{"CONFIG": "/does/not/exist"})

	assert.ErrorContains(t, err, "failed to open config file")
}

func Test_Run_ErrorsIfConfigCantBeParsed(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{"CONFIG": testdata.Path("badly-formatted.conf")})

	assert.ErrorContains(t, err, "failed to parse config file")
}

func Test_Run_ProxiesToUpstream(t *testing.T) {
	upstream := startStaticServer(t)

	c := startCentauri(t, map[string]string{
		"CONFIG":   writeConfig(t, "simple-proxy.conf", "UPSTREAM", upstream),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	b, _ := io.ReadAll(res.Body)
	defer res.Body.Close()
	assert.Contains(t, string(b), "This is the upstream on "+upstream)
}

func Test_Run_SendsXForwardedHeadersToUpstream(t *testing.T) {

	c := startCentauri(t, map[string]string{
		"CONFIG":   writeConfig(t, "simple-proxy.conf", "UPSTREAM", startStaticServer(t)),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	b, _ := io.ReadAll(res.Body)
	defer res.Body.Close()
	assert.Contains(t, string(b), "X-Forwarded-For: 127.0.0.1\n")
	assert.Contains(t, string(b), "X-Forwarded-Host: example.com\n")
	assert.Contains(t, string(b), "X-Forwarded-Proto: https\n")
}

func Test_Run_TrustedDownstreams_PreservesHeadersFromTrustedSource(t *testing.T) {

	c := startCentauri(t, map[string]string{
		"CONFIG":              writeConfig(t, "simple-proxy.conf", "UPSTREAM", startStaticServer(t)),
		"PROVIDER":            "selfsigned",
		"TRUSTED_DOWNSTREAMS": "127.0.0.0/8",
	})

	c.waitReady(t, "example.com")

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/test", nil)
	require.NoError(t, err)
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	req.Header.Set("X-Forwarded-Host", "original.example.com")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Port", "8443")
	req.Header.Set("X_forwarded_prefix", "/underscore")
	req.Header.Set("X.Forwarded.Prefix", "/dotted")

	res, err := proxyDo(c.httpsPort, req)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	b, _ := io.ReadAll(res.Body)
	defer res.Body.Close()

	assert.Contains(t, string(b), "X-Forwarded-For: 10.0.0.1, 127.0.0.1\n")
	assert.Contains(t, string(b), "X-Forwarded-Host: original.example.com\n")
	assert.Contains(t, string(b), "X-Forwarded-Proto: https\n")
	assert.Contains(t, string(b), "X-Forwarded-Port: 8443\n")
	assert.NotContains(t, string(b), "/underscore")
	assert.NotContains(t, string(b), "/dotted")
}

func Test_Run_TrustedDownstreams_ReplacesHeadersFromUntrustedSource(t *testing.T) {

	c := startCentauri(t, map[string]string{
		"CONFIG":              writeConfig(t, "simple-proxy.conf", "UPSTREAM", startStaticServer(t)),
		"PROVIDER":            "selfsigned",
		"TRUSTED_DOWNSTREAMS": "192.168.1.0/24",
	})

	c.waitReady(t, "example.com")

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/test", nil)
	require.NoError(t, err)
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	req.Header.Set("X-Forwarded-Host", "malicious.example.com")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Port", "8443")

	res, err := proxyDo(c.httpsPort, req)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	b, _ := io.ReadAll(res.Body)
	defer res.Body.Close()

	assert.Contains(t, string(b), "X-Forwarded-For: 127.0.0.1\n")
	assert.Contains(t, string(b), "X-Forwarded-Host: example.com\n")
	assert.Contains(t, string(b), "X-Forwarded-Proto: https\n")

	assert.NotContains(t, string(b), "10.0.0.1")
	assert.NotContains(t, string(b), "malicious.example.com")
	assert.NotContains(t, string(b), "8443")
}

func Test_Run_IgnoresBadHeadersFromClients(t *testing.T) {

	c := startCentauri(t, map[string]string{
		"CONFIG":   writeConfig(t, "simple-proxy.conf", "UPSTREAM", startStaticServer(t)),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/test", nil)
	require.NoError(t, err)
	req.Header.Set("X-Forwarded-For", "1.3.3.7")
	req.Header.Set("X-Forwarded-Host", "example.net")
	req.Header.Set("X-Forwarded-Proto", "tcp")
	req.Header.Set("X-Real-IP", "1.3.3.7")
	req.Header.Set("True-Client-Ip", "1.3.3.7")
	req.Header.Set("Forwarded", "1.3.3.7")
	req.Header.Set("Tailscale-User-Login", "acidburn")
	req.Header.Set("Tailscale-User-Name", "Acid Burn")
	req.Header.Set("Tailscale-User-Profile-Pic", "http://example.net/...")
	req.Header.Set("Tailscale-App-Capabilities", "{}")
	req.Header.Set("X_real_ip", "1.3.3.7")
	req.Header.Set("Tailscale_user_login", "acidburn")
	req.Header.Set("X.Real.IP", "1.3.3.7")
	req.Header.Set("Tailscale.User.Login", "acidburn")
	req.Header.Set("X-Forwarded-Port", "31337")
	req.Header.Set("Cf-Connecting-Ip", "1.3.3.7")
	req.Header.Set("X-Original-Url", "/admin")

	res, err := proxyDo(c.httpsPort, req)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	b, _ := io.ReadAll(res.Body)
	defer res.Body.Close()
	// None of the values should be passed
	assert.NotContains(t, string(b), "1.3.3.7")
	assert.NotContains(t, string(b), "example.net")
	assert.NotContains(t, string(b), "tcp")
	assert.NotContains(t, string(b), "acidburn")
	assert.NotContains(t, string(b), "Acid Burn")
	assert.NotContains(t, string(b), "31337")
	assert.NotContains(t, string(b), "/admin")

	// None of the Tailscale headers should exist
	assert.NotContains(t, strings.ToLower(string(b)), "tailscale")
}

func Test_Run_SendsErrorToClientIfUpstreamUnreachable(t *testing.T) {
	c := startCentauri(t, map[string]string{
		"CONFIG":   testdata.Path("simple-proxy-bad-port.conf"),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadGateway, res.StatusCode)

	b, _ := io.ReadAll(res.Body)
	defer res.Body.Close()
	assert.Contains(t, string(b), "The server was unable to complete your request")
}

func Test_Run_ReturnsBadGatewayForUnknownHosts(t *testing.T) {
	upstream := startStaticServer(t)

	var otherHit atomic.Bool
	other := startServer(
		t,
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				otherHit.Store(true)
				w.WriteHeader(http.StatusOK)
			},
		),
	)

	c := startCentauri(t, map[string]string{
		"CONFIG":   writeConfig(t, "subject.conf", "UPSTREAM", upstream),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	conn, err := tls.Dial(
		"tcp",
		fmt.Sprintf("127.0.0.1:%d", c.httpsPort),
		&tls.Config{
			ServerName:         "example.com",
			InsecureSkipVerify: true,
		},
	)
	require.NoError(t, err)
	defer conn.Close()

	_, err = fmt.Fprintf(conn, "GET http://%s/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n", other)
	require.NoError(t, err)

	b, err := io.ReadAll(conn)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(b), "HTTP/1.1 502 "), "unexpected response: %s", b)
	assert.False(t, otherHit.Load())
}

func Test_Run_OnError_ServesErrorPageFromUpstream(t *testing.T) {
	// The primary upstream (127.0.0.1:1) is unreachable, so the route's on_error 502 mapping
	// should cause the response to be served from the error upstream instead of the default page.
	errorUpstream := startStaticServer(t)

	c := startCentauri(t, map[string]string{
		"CONFIG":   writeConfig(t, "on-error.conf", "ERROR_UPSTREAM", errorUpstream),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	// The status code is always the original error (502); the body comes from the error upstream.
	assert.Equal(t, http.StatusBadGateway, res.StatusCode)

	b, _ := io.ReadAll(res.Body)
	defer res.Body.Close()
	assert.Contains(t, string(b), "This is the upstream on "+errorUpstream)
	assert.NotContains(t, string(b), "The server was unable to complete your request")
}

func Test_Run_OnError_DoesNotPassClientForwardedHeadersForRejectedUpgrade(t *testing.T) {
	// ReverseProxy rejects an invalid Upgrade before rewriting the request, and passes the client's
	// own request to the error handler. The error upstream must still only see Centauri's headers.
	errorUpstream := startStaticServer(t)

	c := startCentauri(t, map[string]string{
		"CONFIG":   writeConfig(t, "on-error.conf", "ERROR_UPSTREAM", errorUpstream),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	conn, err := tls.Dial(
		"tcp",
		fmt.Sprintf("127.0.0.1:%d", c.httpsPort),
		&tls.Config{
			ServerName:         "example.com",
			InsecureSkipVerify: true,
		},
	)
	require.NoError(t, err)
	defer conn.Close()

	_, err = fmt.Fprint(
		conn,
		"GET /test HTTP/1.1\r\nHost: example.com\r\nConnection: close, Upgrade\r\nUpgrade: \xff\r\n"+
			"X-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Host: malicious.example.com\r\nX-Real-IP: 6.6.6.6\r\n\r\n",
	)
	require.NoError(t, err)

	b, err := io.ReadAll(conn)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(b), "HTTP/1.1 502 "), "unexpected response: %s", b)
	assert.Contains(t, string(b), "This is the upstream on "+errorUpstream)
	assert.Contains(t, string(b), "X-Forwarded-For: 127.0.0.1\n")
	assert.Contains(t, string(b), "X-Forwarded-Host: example.com\n")
	assert.NotContains(t, string(b), "6.6.6.6")
	assert.NotContains(t, string(b), "malicious.example.com")
}

func Test_Run_OnError_FollowsRedirectFromErrorUpstream(t *testing.T) {
	// The error upstream responds with a redirect; Centauri should follow it itself and serve the
	// final response, rather than passing the redirect on to the client.

	c := startCentauri(t, map[string]string{
		"CONFIG": writeConfig(
			t,
			"on-error.conf",
			"ERROR_UPSTREAM",
			startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/final" {
					w.WriteHeader(http.StatusOK)
					w.Write([]byte("the error page after a redirect"))
					return
				}
				http.Redirect(w, r, "/final", http.StatusFound)
			})),
		),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	// The redirect is resolved by Centauri: the client sees the original 502 with the final body,
	// not a redirect status or a Location header. (The test client does not follow redirects.)
	assert.Equal(t, http.StatusBadGateway, res.StatusCode)
	assert.Empty(t, res.Header.Get("Location"))

	b, _ := io.ReadAll(res.Body)
	defer res.Body.Close()
	assert.Contains(t, string(b), "the error page after a redirect")
}

func Test_Run_OnError_DoesNotFollowRedirectToUnconfiguredHost(t *testing.T) {
	// Centauri only connects to configured upstreams, so a redirect from the error upstream to
	// some other server must not be followed.
	var otherHit atomic.Bool
	other := startServer(
		t,
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				otherHit.Store(true)
				w.Write([]byte("the other server"))
			},
		),
	)

	c := startCentauri(t, map[string]string{
		"CONFIG": writeConfig(
			t,
			"on-error.conf",
			"ERROR_UPSTREAM",
			startServer(
				t,
				http.HandlerFunc(
					func(w http.ResponseWriter, r *http.Request) {
						http.Redirect(w, r, "http://"+other+"/final", http.StatusFound)
					},
				),
			),
		),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadGateway, res.StatusCode)

	b, _ := io.ReadAll(res.Body)
	defer res.Body.Close()
	assert.Contains(t, string(b), "The server was unable to complete your request")
	assert.False(t, otherHit.Load())
}

func Test_Run_OnError_PassesHeadersFromErrorUpstream(t *testing.T) {
	// Headers set by the error upstream (such as Content-Type) should be served to the client.

	c := startCentauri(t, map[string]string{
		"CONFIG": writeConfig(
			t,
			"on-error.conf",
			"ERROR_UPSTREAM",
			startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(`{"error":"bad gateway"}`))
			})),
		),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadGateway, res.StatusCode)
	assert.Equal(t, "application/json", res.Header.Get("Content-Type"))

	b, _ := io.ReadAll(res.Body)
	defer res.Body.Close()
	assert.JSONEq(t, `{"error":"bad gateway"}`, string(b))
}

func Test_Run_ReloadsConfigOnHUP(t *testing.T) {
	upstream := startStaticServer(t)

	// Start with our bad port
	configPath := filepath.Join(t.TempDir(), "centauri.conf")
	b, err := os.ReadFile(testdata.Path("simple-proxy-bad-port.conf"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(configPath, b, os.FileMode(0600)))

	c := startCentauri(t, map[string]string{"CONFIG": configPath, "PROVIDER": "selfsigned"})

	c.waitReady(t, "example.com")

	// Make sure we're using the "bad" config
	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadGateway, res.StatusCode)

	// Update the config
	b, err = os.ReadFile(writeConfig(t, "simple-proxy.conf", "UPSTREAM", upstream))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(configPath, b, os.FileMode(0600)))

	// Send a HUP
	c.signals <- syscall.SIGHUP

	// Now the same request should work
	waitFor(t, "the reloaded config", func() bool {
		res, err := proxyGet(c.httpsPort, "https://example.com/test")
		require.NoError(t, err)
		res.Body.Close()
		if res.StatusCode == http.StatusBadGateway {
			return false
		}
		assert.Equal(t, http.StatusOK, res.StatusCode)
		return true
	})
}

func Test_Run_ObtainsCertificatesUsingAcme(t *testing.T) {
	upstream := startStaticServer(t)

	p := startPebble(t, "pebble-config.json")

	userPem, err := os.CreateTemp(t.TempDir(), "centauri-integration-test-user-*.pem")
	require.NoError(t, err)
	userPem.Close()
	os.Remove(userPem.Name())
	defer os.Remove(userPem.Name())

	certsJson, err := os.CreateTemp(t.TempDir(), "centauri-integration-test-certs-*.json")
	require.NoError(t, err)
	certsJson.Close()
	os.Remove(certsJson.Name())
	defer os.Remove(certsJson.Name())

	c := startCentauri(t, map[string]string{
		"CONFIG":                          writeConfig(t, "simple-proxy.conf", "UPSTREAM", upstream),
		"PROVIDER":                        "lego",
		"DNS_PROVIDER":                    "exec",
		"EXEC_PATH":                       testdata.Path("update.sh"),
		"ACME_EMAIL":                      "test@example.com",
		"ACME_DIRECTORY":                  p.directory,
		"CHALLTESTSRV_MANAGEMENT_ADDRESS": p.challengeManagementAddress,
		"ACME_DISABLE_PROPAGATION_CHECK":  "true",
		"USER_DATA":                       userPem.Name(),
		"CERTIFICATE_STORE":               certsJson.Name(),
		"LEGO_CA_CERTIFICATES":            testdata.Path("pebble.minica.pem"),
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Contains(t, res.TLS.PeerCertificates[0].Issuer.CommonName, "Pebble Intermediate CA")
}

func Test_Run_ObtainsCertificatesUsingAcmeWithExternalAccountBinding(t *testing.T) {
	upstream := startStaticServer(t)

	p := startPebble(t, "pebble-config-eab.json")

	userPem, err := os.CreateTemp(t.TempDir(), "centauri-integration-test-user-*.pem")
	require.NoError(t, err)
	userPem.Close()
	os.Remove(userPem.Name())
	defer os.Remove(userPem.Name())

	certsJson, err := os.CreateTemp(t.TempDir(), "centauri-integration-test-certs-*.json")
	require.NoError(t, err)
	certsJson.Close()
	os.Remove(certsJson.Name())
	defer os.Remove(certsJson.Name())

	c := startCentauri(t, map[string]string{
		"CONFIG":                          writeConfig(t, "simple-proxy.conf", "UPSTREAM", upstream),
		"PROVIDER":                        "lego",
		"DNS_PROVIDER":                    "exec",
		"EXEC_PATH":                       testdata.Path("update.sh"),
		"ACME_EMAIL":                      "test@example.com",
		"ACME_DIRECTORY":                  p.directory,
		"CHALLTESTSRV_MANAGEMENT_ADDRESS": p.challengeManagementAddress,
		"ACME_DISABLE_PROPAGATION_CHECK":  "true",
		"ACME_EXTERNAL_KID":               "kid-1",
		"ACME_EXTERNAL_HMAC":              "w7rzMImDLQBdYxpKZLT9x9g2QU3_yrBH6ZxzzpZ4Jto",
		"USER_DATA":                       userPem.Name(),
		"CERTIFICATE_STORE":               certsJson.Name(),
		"LEGO_CA_CERTIFICATES":            testdata.Path("pebble.minica.pem"),
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Contains(t, res.TLS.PeerCertificates[0].Issuer.CommonName, "Pebble Intermediate CA")
}

func Test_Run_ObtainsCertificatesUsingAcmeAfterInitialConnectionFails(t *testing.T) {
	upstream := startStaticServer(t)

	p := startPebble(t, "pebble-config.json")

	// Fail the first request for the directory, then pass subsequent ones through to pebble.
	var directoryRequested atomic.Bool
	pebbleClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	directory := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if !directoryRequested.Swap(true) {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}

				res, err := pebbleClient.Get(p.directory)
				if err != nil {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				defer res.Body.Close()

				w.Header().Set("Content-Type", res.Header.Get("Content-Type"))
				w.WriteHeader(res.StatusCode)
				_, _ = io.Copy(w, res.Body)
			},
		),
	)
	defer directory.Close()

	directoryCa := filepath.Join(t.TempDir(), "directory.pem")
	require.NoError(
		t,
		os.WriteFile(
			directoryCa,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: directory.Certificate().Raw}),
			0o600,
		),
	)

	c := startCentauri(t, map[string]string{
		"CONFIG":                          writeConfig(t, "simple-proxy.conf", "UPSTREAM", upstream),
		"PROVIDER":                        "lego",
		"DNS_PROVIDER":                    "exec",
		"EXEC_PATH":                       testdata.Path("update.sh"),
		"ACME_EMAIL":                      "test@example.com",
		"ACME_DIRECTORY":                  directory.URL,
		"CHALLTESTSRV_MANAGEMENT_ADDRESS": p.challengeManagementAddress,
		"ACME_DISABLE_PROPAGATION_CHECK":  "true",
		"USER_DATA":                       filepath.Join(t.TempDir(), "user.pem"),
		"CERTIFICATE_STORE":               filepath.Join(t.TempDir(), "certs.json"),
		"LEGO_CA_CERTIFICATES": testdata.Path("pebble.minica.pem") + string(
			os.PathListSeparator,
		) + directoryCa,
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Contains(t, res.TLS.PeerCertificates[0].Issuer.CommonName, "Pebble Intermediate CA")
	assert.True(t, directoryRequested.Load())
}

func Test_Run_ObtainsCertificatesUsingAcmeWithConfiguredKeyTypes(t *testing.T) {
	upstream := startStaticServer(t)
	p := startPebble(t, "pebble-config.json")
	userPath := filepath.Join(t.TempDir(), "user.pem")

	c := startCentauri(t, map[string]string{
		"CONFIG":                          writeConfig(t, "simple-proxy.conf", "UPSTREAM", upstream),
		"PROVIDER":                        "lego",
		"DNS_PROVIDER":                    "exec",
		"EXEC_PATH":                       testdata.Path("update.sh"),
		"ACME_EMAIL":                      "test@example.com",
		"ACME_DIRECTORY":                  p.directory,
		"ACME_KEY_TYPE":                   "rsa2048",
		"ACME_ACCOUNT_KEY_TYPE":           "ec256",
		"CHALLTESTSRV_MANAGEMENT_ADDRESS": p.challengeManagementAddress,
		"ACME_DISABLE_PROPAGATION_CHECK":  "true",
		"USER_DATA":                       userPath,
		"CERTIFICATE_STORE":               filepath.Join(t.TempDir(), "certs.json"),
		"LEGO_CA_CERTIFICATES":            testdata.Path("pebble.minica.pem"),
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.IsType(t, &rsa.PublicKey{}, res.TLS.PeerCertificates[0].PublicKey)

	b, err := os.ReadFile(userPath)
	require.NoError(t, err)
	var saved struct{ Key string }
	require.NoError(t, json.Unmarshal(b, &saved))
	key, err := certcrypto.ParsePEMPrivateKey([]byte(saved.Key))
	require.NoError(t, err)
	keyType, err := certcrypto.GetPrivateKeyType(key)
	require.NoError(t, err)
	assert.Equal(t, certcrypto.EC256, keyType)
}

func Test_Run_ObtainsCertificatesUsingSeveralAcmeProviders(t *testing.T) {
	p := startPebble(t, "pebble-config.json")
	dataDir := t.TempDir()

	c := startCentauri(t, map[string]string{
		"CONFIG": writeConfig(t, "several-providers.conf", "UPSTREAM", startStaticServer(t)),
		"ACME_PROVIDERS": "name=unreachable directory=https://127.0.0.1:1/dir; " +
			"name=one directory=" + p.directory + "; " +
			"name=two directory=" + p.directory + " profile=shortlived key-type=RSA2048",
		"CERTIFICATE_PROVIDERS":           "one",
		"DNS_PROVIDER":                    "exec",
		"EXEC_PATH":                       testdata.Path("update.sh"),
		"CHALLTESTSRV_MANAGEMENT_ADDRESS": p.challengeManagementAddress,
		"ACME_DISABLE_PROPAGATION_CHECK":  "true",
		"USER_DATA":                       filepath.Join(dataDir, "user.pem"),
		"CERTIFICATE_STORE":               filepath.Join(dataDir, "certs.json"),
		"LEGO_CA_CERTIFICATES":            testdata.Path("pebble.minica.pem"),
	})

	c.waitReady(t, "one.example.com")
	c.waitReady(t, "two.example.com")

	res, err := proxyGet(c.httpsPort, "https://one.example.com/test")
	require.NoError(t, err)
	_ = res.Body.Close()
	assert.IsType(t, &ecdsa.PublicKey{}, res.TLS.PeerCertificates[0].PublicKey)

	res, err = proxyGet(c.httpsPort, "https://two.example.com/test")
	require.NoError(t, err)
	_ = res.Body.Close()
	leaf := res.TLS.PeerCertificates[0]
	assert.IsType(t, &rsa.PublicKey{}, leaf.PublicKey)
	assert.Less(t, leaf.NotAfter.Sub(leaf.NotBefore), 7*24*time.Hour)

	waitFor(t, "two.example.com to have a certificate for clients without RSA support", func() bool {
		conn, err := (&tls.Dialer{
			Config: &tls.Config{
				ServerName:         "two.example.com",
				InsecureSkipVerify: true,
				MaxVersion:         tls.VersionTLS12,
				CipherSuites:       []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
			},
		}).DialContext(t.Context(), "tcp", fmt.Sprintf("127.0.0.1:%d", c.httpsPort))
		if err != nil {
			require.ErrorContains(t, err, "handshake failure")
			return false
		}
		defer conn.Close()
		leaf := conn.(*tls.Conn).ConnectionState().PeerCertificates[0]
		return assert.IsType(t, &ecdsa.PublicKey{}, leaf.PublicKey)
	})

	assert.FileExists(t, filepath.Join(dataDir, "user-one.pem"))
	assert.FileExists(t, filepath.Join(dataDir, "user-two.pem"))
}

func Test_Run_ErrorsIfProvidersAreMisconfigured(t *testing.T) {
	tests := []struct {
		name string
		cfg  map[string]string
		err  string
	}{
		{
			"ACME_PROVIDERS with a setting it replaces",
			map[string]string{"ACME_PROVIDERS": "name=lego", "ACME_KEY_TYPE": "EC384"},
			"acme-providers can't be used with: acme-key-type",
		},
		{
			"invalid ACME_PROVIDERS",
			map[string]string{"ACME_PROVIDERS": "directory=https://example.com/"},
			"invalid ACME providers",
		},
		{
			"default CERTIFICATE_PROVIDERS without lego",
			map[string]string{"ACME_PROVIDERS": "name=other"},
			`invalid certificate providers: unknown certificate provider: "lego"`,
		},
		{
			"undefined provider in CERTIFICATE_PROVIDERS",
			map[string]string{"CERTIFICATE_PROVIDERS": "selfsigned missing"},
			`invalid certificate providers: unknown certificate provider: "missing"`,
		},
		{
			"undefined provider in a route",
			map[string]string{
				"VALIDATE": "true",
				"CONFIG":   writeConfig(t, "several-providers.conf", "UPSTREAM", "127.0.0.1:8080"),
			},
			`line 3: unknown certificate provider: "one"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.ErrorContains(t, runTest(make(chan os.Signal, 1), tt.cfg), tt.err)
		})
	}
}

func Test_Run_ErrorsIfKeyTypeIsUnknown(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{
		"CONFIG":            writeConfig(t, "simple-proxy.conf", "UPSTREAM", "localhost:1"),
		"ACME_KEY_TYPE":     "rsa1024",
		"CERTIFICATE_STORE": filepath.Join(t.TempDir(), "certs.json"),
	})
	assert.ErrorContains(t, err, "invalid ACME key type")
}

func Test_Run_ErrorsIfAccountKeyTypeIsUnknown(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{
		"CONFIG":                writeConfig(t, "simple-proxy.conf", "UPSTREAM", "localhost:1"),
		"ACME_ACCOUNT_KEY_TYPE": "ec521",
		"CERTIFICATE_STORE":     filepath.Join(t.TempDir(), "certs.json"),
	})
	assert.ErrorContains(t, err, "invalid ACME account key type")
}

func Test_Run_ErrorsIfDnsProviderCannotBeCreated(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{
		"CONFIG":            writeConfig(t, "simple-proxy.conf", "UPSTREAM", "localhost:1"),
		"DNS_PROVIDER":      "not-a-real-provider",
		"CERTIFICATE_STORE": filepath.Join(t.TempDir(), "certs.json"),
	})
	assert.ErrorContains(t, err, "not-a-real-provider")
}

func Test_Run_ValidateFlag_ExitsSuccessfullyWithValidConfig(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{
		"VALIDATE": "true",
		"CONFIG":   writeConfig(t, "simple-proxy.conf", "UPSTREAM", "127.0.0.1:8080"),
	})

	assert.NoError(t, err)
}

func Test_Run_ValidateFlag_ExitsWithErrorForMissingConfig(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{"VALIDATE": "true", "CONFIG": "/does/not/exist.conf"})

	assert.ErrorContains(t, err, "failed to open config file")
}

func Test_Run_ValidateFlag_ExitsWithErrorForInvalidConfig(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{
		"VALIDATE": "true",
		"CONFIG":   testdata.Path("badly-formatted.conf"),
	})

	assert.ErrorContains(t, err, "failed to parse config file")
}

func Test_Run_ValidateFlag_DoesNotStartServer(t *testing.T) {
	signalChan := make(chan os.Signal, 1)
	doneChan := make(chan struct{}, 1)
	configPath := writeConfig(t, "simple-proxy.conf", "UPSTREAM", "127.0.0.1:8080")

	go func() {
		err := runTest(signalChan, map[string]string{"VALIDATE": "true", "CONFIG": configPath, "FRONTEND": "tcp"})

		assert.NoError(t, err)
		doneChan <- struct{}{}
	}()

	select {
	case <-doneChan:
	case <-time.After(5 * time.Second):
		t.Fatal("Validation timed out - server may have started when it shouldn't have")
	}
}

func Test_Run_ValidateFlag_WorksWithDifferentConfigPaths(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{
		"VALIDATE": "true",
		"CONFIG":   writeConfig(t, "simple-proxy.conf", "UPSTREAM", "127.0.0.1:8080"),
	})
	require.NoError(t, err)

	tempFile, err := os.CreateTemp(t.TempDir(), "centauri-validate-test-*.conf")
	require.NoError(t, err)
	defer os.Remove(tempFile.Name())

	_, err = tempFile.WriteString("route test.example.com\n    upstream 127.0.0.1:8080\n")
	require.NoError(t, err)
	tempFile.Close()

	err = runTest(make(chan os.Signal, 1), map[string]string{"VALIDATE": "true", "CONFIG": tempFile.Name()})
	assert.NoError(t, err)
}

func Test_Run_RedirectsToPrimaryDomain(t *testing.T) {
	upstream := startStaticServer(t)

	c := startCentauri(t, map[string]string{
		"CONFIG":   writeConfig(t, "domain-redirect.conf", "UPSTREAM", upstream),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	// Test HTTPS redirect from www.example.com to example.com
	res, err := proxyGet(c.httpsPort, "https://www.example.com/test?param=value")
	require.NoError(t, err)
	assert.Equal(t, http.StatusPermanentRedirect, res.StatusCode)
	assert.Equal(t, "https://example.com/test?param=value", res.Header.Get("Location"))

	// Test that requests to primary domain (example.com) are not redirected
	res, err = proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	b, _ := io.ReadAll(res.Body)
	defer res.Body.Close()
	assert.Contains(t, string(b), "This is the upstream on "+upstream)
}

func Test_Run_UsesSubjectForCertificateNames(t *testing.T) {
	upstream := startStaticServer(t)

	c := startCentauri(t, map[string]string{
		"CONFIG":   writeConfig(t, "subject.conf", "UPSTREAM", upstream),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	res, err := proxyGet(c.httpsPort, "https://example.com/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	cert := res.TLS.PeerCertificates[0]
	assert.Equal(t, "example.com", cert.Subject.CommonName)
	assert.Equal(t, []string{"example.com", "*.example.com"}, cert.DNSNames)
	assert.NotContains(t, cert.DNSNames, "www.example.com")

	b, _ := io.ReadAll(res.Body)
	defer res.Body.Close()
	assert.Contains(t, string(b), "This is the upstream on "+upstream)
}

func Test_Run_RedirectsHttpToHttps(t *testing.T) {

	c := startCentauri(t, map[string]string{
		"CONFIG":   writeConfig(t, "simple-proxy.conf", "UPSTREAM", startStaticServer(t)),
		"PROVIDER": "selfsigned",
	})

	c.waitReady(t, "example.com")

	// Test HTTP to HTTPS redirect
	res, err := getClientProxy(c.httpPort).Get("http://example.com/test?param=value")
	require.NoError(t, err)
	assert.Equal(t, http.StatusPermanentRedirect, res.StatusCode)
	assert.Equal(t, "https://example.com/test?param=value", res.Header.Get("Location"))

	// Test HTTP to HTTPS redirect strips port
	res, err = getClientProxy(c.httpPort).Get("http://example.com:80/test")
	require.NoError(t, err)
	assert.Equal(t, http.StatusPermanentRedirect, res.StatusCode)
	assert.Equal(t, "https://example.com/test", res.Header.Get("Location"))

	// Test that invalid host header returns 400
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com/test", nil)
	require.NoError(t, err)
	req.Host = "invalid..domain"

	res, err = getClientProxy(c.httpPort).Do(req)
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, res.StatusCode)
}

func Test_Run_ClosesIdleConnections(t *testing.T) {
	c := startCentauri(t, map[string]string{
		"CONFIG":       writeConfig(t, "simple-proxy.conf", "UPSTREAM", startStaticServer(t)),
		"PROVIDER":     "selfsigned",
		"IDLE_TIMEOUT": "100ms",
	})

	c.waitReady(t, "example.com")

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", c.httpPort))
	require.NoError(t, err)
	defer conn.Close()

	_, err = fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	require.NoError(t, err)

	reader := bufio.NewReader(conn)
	res, err := http.ReadResponse(reader, nil)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	assert.Equal(t, http.StatusPermanentRedirect, res.StatusCode)

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	_, err = reader.ReadByte()
	assert.ErrorIs(t, err, io.EOF)
}

func Test_buildVersion(t *testing.T) {
	const revision = "0123456789abcdef0123456789abcdef01234567"
	tests := []struct {
		name     string
		version  string
		revision string
		modified bool
		expected string
	}{
		{
			name:     "release",
			version:  "v2.14.0",
			revision: revision,
			expected: "v2.14.0",
		},
		{
			name:     "release without vcs info",
			version:  "v2.14.0",
			expected: "v2.14.0",
		},
		{
			name:     "pre-release",
			version:  "v2.14.0-rc.1",
			revision: revision,
			expected: "v2.14.0-rc.1",
		},
		{
			name:     "commit after release",
			version:  "v2.14.1-0.20270102030405-0123456789ab",
			revision: revision,
			expected: revision,
		},
		{
			name:     "commit after pre-release",
			version:  "v2.14.0-rc.1.0.20270102030405-0123456789ab",
			revision: revision,
			expected: revision,
		},
		{
			name:     "commit without earlier release",
			version:  "v2.0.0-20270102030405-0123456789ab",
			revision: revision,
			expected: revision,
		},
		{
			name:     "dirty release",
			version:  "v2.14.0+dirty",
			revision: revision,
			modified: true,
			expected: revision,
		},
		{
			name:     "devel",
			version:  "(devel)",
			revision: revision,
			expected: revision,
		},
		{
			name:     "devel without vcs info",
			version:  "(devel)",
			expected: "unknown",
		},
		{
			name:     "pseudo-version without vcs info",
			version:  "v2.14.1-0.20270102030405-0123456789ab",
			expected: "unknown",
		},
		{
			name:     "no info",
			expected: "unknown",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := &debug.BuildInfo{}
			info.Main.Version = tt.version
			if tt.revision != "" {
				info.Settings = []debug.BuildSetting{
					{Key: "vcs.revision", Value: tt.revision},
					{Key: "vcs.modified", Value: strconv.FormatBool(tt.modified)},
				}
			}
			assert.Equal(t, tt.expected, buildVersion(info))
		})
	}
}

func runTest(signalChan <-chan os.Signal, cfg map[string]string) error {
	// Use a new flag set each time, so that flags set by previous tests don't count as having been set.
	flags := flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	flag.CommandLine.VisitAll(func(f *flag.Flag) {
		if !strings.HasPrefix(f.Name, "test") {
			if err := f.Value.Set(f.DefValue); err != nil {
				panic(fmt.Sprintf("Failed to reset flag %s to its default %s: %v", f.Name, f.DefValue, err))
			}
		}
		flags.Var(f.Value, f.Name, f.Usage)
	})
	flag.CommandLine = flags

	// Avoid the default ports, which may already be in use. Tests can override these.
	ports := freePorts(2)
	env := map[string]string{
		"HTTP_PORT":  strconv.Itoa(ports[0]),
		"HTTPS_PORT": strconv.Itoa(ports[1]),
		// Pebble's DNS server is updated immediately.
		"ACME_PROPAGATION_DELAY": "0s",
	}
	maps.Copy(env, cfg)

	for key, value := range env {
		os.Setenv(key, value)
		defer os.Unsetenv(key)
	}

	return run([]string{}, signalChan)
}

type centauri struct {
	httpPort  int
	httpsPort int
	signals   chan os.Signal
	stopOnce  sync.Once
	done      chan struct{}
	err       error
}

// startCentauri runs Centauri with the TCP frontend listening on free ports. It is stopped when the test
// finishes, regardless of whether the test passed, so it never holds on to ports used by later tests.
func startCentauri(t *testing.T, cfg map[string]string) *centauri {
	ports := freePorts(2)
	c := &centauri{
		httpPort:  ports[0],
		httpsPort: ports[1],
		signals:   make(chan os.Signal, 1),
		done:      make(chan struct{}),
	}

	env := map[string]string{}
	maps.Copy(env, cfg)
	env["FRONTEND"] = "tcp"
	env["HTTP_PORT"] = strconv.Itoa(c.httpPort)
	env["HTTPS_PORT"] = strconv.Itoa(c.httpsPort)
	go func() {
		defer close(c.done)
		c.err = runTest(c.signals, env)
	}()

	t.Cleanup(func() { c.stop(t) })
	return c
}

// waitReady waits until Centauri is listening on both ports and completes a TLS handshake for serverName,
// which it only does once the route is installed and has a certificate.
func (c *centauri) waitReady(t *testing.T, serverName string) {
	t.Helper()
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	waitFor(t, "centauri to serve "+serverName, func() bool {
		select {
		case <-c.done:
			require.FailNow(t, "centauri exited before it was ready", "error: %v", c.err)
		default:
		}

		conn, err := dialer.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", c.httpPort))
		if errors.Is(err, syscall.ECONNREFUSED) {
			return false
		}
		require.NoError(t, err)
		_ = conn.Close()

		tlsConn, err := tls.DialWithDialer(
			dialer,
			"tcp",
			fmt.Sprintf("127.0.0.1:%d", c.httpsPort),
			&tls.Config{ServerName: serverName, InsecureSkipVerify: true},
		)
		if errors.Is(err, syscall.ECONNREFUSED) ||
			(err != nil && strings.Contains(err.Error(), "tls: unrecognized name")) {
			return false
		}
		require.NoError(t, err)
		_ = tlsConn.Close()
		return true
	})
}

func (c *centauri) stop(t *testing.T) {
	c.stopOnce.Do(func() {
		select {
		case c.signals <- os.Interrupt:
		case <-c.done:
		}

		select {
		case <-c.done:
			require.NoError(t, c.err)
		case <-time.After(30 * time.Second):
			t.Error("timed out waiting for centauri to stop")
		}
	})
}

// waitFor calls check until it returns true, failing the test if that takes too long. check should only
// return false in the state being waited out, and fail the test in any other unexpected state.
func waitFor(t *testing.T, what string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for !check() {
		if time.Now().After(deadline) {
			require.FailNow(t, "timed out waiting for "+what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// freePorts finds n distinct TCP ports that are currently free.
func freePorts(n int) []int {
	ports := make([]int, 0, n)
	for range n {
		listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", ":0")
		if err != nil {
			panic(fmt.Sprintf("Failed to find a free port: %v", err))
		}
		defer listener.Close()
		ports = append(ports, listener.Addr().(*net.TCPAddr).Port)
	}
	return ports
}

// writeConfig expands ${VARIABLES} in the named testdata file using the given key/value pairs, and
// writes the result to a temporary file.
func writeConfig(t *testing.T, name string, vars ...string) string {
	b, err := os.ReadFile(testdata.Path(name))
	require.NoError(t, err)

	values := make(map[string]string)
	for i := 0; i < len(vars); i += 2 {
		values[vars[i]] = vars[i+1]
	}

	content := os.Expand(string(b), func(key string) string {
		value, ok := values[key]
		if !ok {
			t.Fatalf("no value provided for %s in %s", key, name)
		}
		return value
	})

	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(content), os.FileMode(0600)))
	return path
}

// startStaticServer starts an upstream that echoes its address and the request headers, returning its address.
func startStaticServer(t *testing.T) string {
	listener := listen(t)
	addr := listener.Addr().String()
	serve(t, listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(fmt.Sprintf("This is the upstream on %s\n\nYou provided headers:\n", addr)))
		for k := range r.Header {
			w.Write([]byte(fmt.Sprintf("%s: %s\n", k, r.Header.Get(k))))
		}
	}))
	return addr
}

// startServer starts an upstream using the given handler, returning its address.
func startServer(t *testing.T, handler http.Handler) string {
	listener := listen(t)
	serve(t, listener, handler)
	return listener.Addr().String()
}

func listen(t *testing.T) net.Listener {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	return listener
}

func serve(t *testing.T, listener net.Listener, handler http.Handler) {
	errChan := make(chan error, 1)

	go func() {
		panic(<-errChan)
	}()
	srv := frontend.NewServer(handler, errChan, 0)
	go srv.Start(listener)
	t.Cleanup(func() {
		srv.Stop(context.Background())
		_ = listener.Close()
	})
}

func sendNetworkConfig(conn net.Conn, config []byte) error {
	// Send magic bytes
	if _, err := conn.Write([]byte("CENTAURI")); err != nil {
		return err
	}

	// Send version (4 bytes: 0x00 0x00 0x00 0x01)
	version := []byte{0x00, 0x00, 0x00, 0x01}
	if _, err := conn.Write(version); err != nil {
		return err
	}

	// Send payload length (big-endian)
	length := make([]byte, 4)
	binary.BigEndian.PutUint32(length, uint32(len(config)))
	if _, err := conn.Write(length); err != nil {
		return err
	}

	// Send payload
	if _, err := conn.Write(config); err != nil {
		return err
	}

	return nil
}

func proxyGet(realPort int, fakeUrl string) (*http.Response, error) {
	return getClientProxy(realPort).Get(fakeUrl)
}

func proxyDo(realPort int, req *http.Request) (*http.Response, error) {
	return getClientProxy(realPort).Do(req)
}

func getClientProxy(realPort int) *http.Client {
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				addr = fmt.Sprintf("127.0.0.1:%d", realPort)
				return dialer.Dial(network, addr)
			},
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type pebble struct {
	directory                  string
	challengeManagementAddress string
}

// startPebble starts pebble and its challenge test server on free ports, stopping them when the test finishes.
func startPebble(t *testing.T, configName string) *pebble {
	ports := freePorts(4)
	dnsAddress := fmt.Sprintf("localhost:%d", ports[0])
	p := &pebble{
		directory:                  fmt.Sprintf("https://localhost:%d/dir", ports[1]),
		challengeManagementAddress: fmt.Sprintf("localhost:%d", ports[2]),
	}

	startPebbleTool(
		t,
		"pebble-challtestsrv",
		nil,
		"-http01",
		"",
		"-https01",
		"",
		"-tlsalpn01",
		"",
		"-doh",
		"",
		"-dnsserver",
		dnsAddress,
		"-management",
		p.challengeManagementAddress,
	)

	startPebbleTool(
		t,
		"pebble",
		[]string{"PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0"},
		"-strict",
		"-config",
		writeConfig(
			t,
			configName,
			"PEBBLE_ADDRESS",
			fmt.Sprintf("localhost:%d", ports[1]),
			"PEBBLE_MANAGEMENT_ADDRESS",
			fmt.Sprintf("localhost:%d", ports[3]),
		),
		"-dnsserver",
		dnsAddress,
	)

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	require.Eventually(
		t,
		func() bool {
			resp, err := client.Get(p.directory)
			if err != nil {
				return false
			}
			resp.Body.Close()
			return resp.StatusCode == http.StatusOK
		},
		time.Minute,
		500*time.Millisecond,
		"pebble did not start",
	)

	return p
}

// startPebbleTool runs one of pebble's commands, and waits for it to exit when the test finishes.
func startPebbleTool(t *testing.T, name string, env []string, args ...string) {
	cmd := exec.CommandContext(
		context.Background(),
		"go",
		append([]string{"tool", "github.com/letsencrypt/pebble/v2/cmd/" + name}, args...)...,
	)
	cmd.Dir = testdata.Path(".")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), env...)
	require.NoError(t, cmd.Start())

	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()

	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-exited
		}
	})
}
