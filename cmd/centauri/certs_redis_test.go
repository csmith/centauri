//go:build integration && !noredis

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"chameth.com/centauri/v2/cmd/centauri/testdata"
	"chameth.com/centauri/v2/internal/certificate"
	"github.com/alicebob/miniredis/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Run_ErrorsIfRedisCertificateStoreUnreachable(t *testing.T) {
	err := runTest(make(chan os.Signal, 1), map[string]string{
		"CERTIFICATE_STORE_TYPE": "redis",
		"REDIS_ADDRESS":          "127.0.0.1:1",
	})

	require.ErrorContains(t, err, "certificate store error")
	assert.ErrorContains(t, err, "unable to reach redis")
}

func Test_Run_UsesRedisCertificateStore(t *testing.T) {
	server := miniredis.RunT(t)

	upstream := startStaticServer(t)

	c := startCentauri(t, map[string]string{
		"CONFIG":                 writeConfig(t, "simple-proxy.conf", "UPSTREAM", upstream),
		"PROVIDER":               "selfsigned",
		"CERTIFICATE_STORE_TYPE": "redis",
		"REDIS_ADDRESS":          server.Addr(),
		"REDIS_KEY_PREFIX":       "centauri-test",
	})

	start := time.Now()
	for time.Since(start) < 30*time.Second {
		time.Sleep(500 * time.Millisecond)

		res, err := proxyGet(c.httpsPort, "https://example.com/test")
		if err != nil {
			continue
		}

		assert.Equal(t, http.StatusOK, res.StatusCode)
		require.True(t, server.Exists("centauri-test:certificates"), "certificate should be stored in redis")

		return
	}

	assert.Fail(t, "timeout exceeded")
}

func Test_Run_ObtainsCertificatesUsingAcmeWithRedisStore(t *testing.T) {
	server := miniredis.RunT(t)

	upstream := startStaticServer(t)

	p := startPebble(t, "pebble-config.json")

	userPem, err := os.CreateTemp(t.TempDir(), "centauri-integration-test-user-*.pem")
	require.NoError(t, err)
	userPem.Close()
	os.Remove(userPem.Name())
	defer os.Remove(userPem.Name())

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
		"CERTIFICATE_STORE_TYPE":          "redis",
		"REDIS_ADDRESS":                   server.Addr(),
		"REDIS_KEY_PREFIX":                "centauri-test",
		"LEGO_CA_CERTIFICATES":            testdata.Path("pebble.minica.pem"),
	})

	start := time.Now()
	for time.Since(start) < time.Minute {
		time.Sleep(2 * time.Second)

		res, err := proxyGet(c.httpsPort, "https://example.com/test")
		if err != nil && strings.Contains(err.Error(), "tls: unrecognized name") {
			slog.Warn("Centauri isn't serving a cert yet, waiting...")
			continue
		}

		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, res.StatusCode)

		servedCert := res.TLS.PeerCertificates[0]
		assert.Contains(t, servedCert.Issuer.CommonName, "Pebble Intermediate CA")

		// The certificate should have been saved in redis under a hash keyed by provider, subject and alt names.
		require.True(t, server.Exists("centauri-test:certificates"), "certificate should be stored in redis")
		raw := server.HGet("centauri-test:certificates", "lego;example.com")
		require.NotEmpty(t, raw, "certificate should be stored under the lego;example.com hash field")

		var details certificate.Details
		require.NoError(t, json.Unmarshal([]byte(raw), &details))
		assert.Equal(t, "lego", details.Provider)
		assert.Equal(t, "example.com", details.Subject)
		assert.Empty(t, details.AltNames)
		assert.True(t, details.ValidFor(0), "stored certificate should not be expired")

		// The stored certificate should be the one we were served, and pair up with the stored private key.
		block, _ := pem.Decode([]byte(details.Certificate))
		require.NotNil(t, block, "stored certificate should be valid PEM")
		storedCert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		assert.Equal(t, servedCert.Raw, storedCert.Raw, "served certificate should match the one stored in redis")
		assert.Contains(t, storedCert.Issuer.CommonName, "Pebble Intermediate CA")

		_, err = tls.X509KeyPair([]byte(details.Certificate), []byte(details.PrivateKey))
		assert.NoError(t, err, "stored private key should match the stored certificate")

		return
	}

	assert.Fail(t, "timeout exceeded")
}
