package certificate

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_NewProvider_errorsIfLegoSupplierCannotBeCreated(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "certs.json"))
	require.NoError(t, err)

	_, err = NewProvider(
		t.Context(),
		ProviderConfig{
			Store: store,
			Lego: map[string]*LegoSupplierConfig{
				"lego": {Path: filepath.Join(t.TempDir(), "missing", "user.pem")},
			},
			PreferredSuppliers: [][]string{
				{"lego"},
				{"selfsigned"},
			},
		},
	)
	assert.ErrorContains(t, err, "unable to write to path")
}

func Test_NewProvider_doesNotFallBackToSelfSignedWhileLegoIsConnecting(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "certs.json"))
	require.NoError(t, err)

	provider, err := NewProvider(
		t.Context(),
		ProviderConfig{
			Store: store,
			Lego:  map[string]*LegoSupplierConfig{"lego": unavailableLegoConfig(t)},
			PreferredSuppliers: [][]string{
				{"lego"},
				{"selfsigned"},
			},
		},
	)
	require.NoError(t, err)

	assert.Equal(t, []string{"lego"}, provider.Suppliers(nil))
	_, err = provider.GetCertificate(t.Context(), "lego", "example.com", nil)
	assert.ErrorIs(t, err, errNotConnected)
}

func Test_NewProvider_servesStoredLegoCertificatesWhileLegoIsConnecting(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "certs.json"))
	require.NoError(t, err)

	details, err := NewSelfSignedSupplier().GetCertificate(t.Context(), "example.com", nil, false)
	require.NoError(t, err)
	details.Provider = "lego"
	details.NotAfter = time.Now().Add(60 * 24 * time.Hour)
	require.NoError(t, store.SaveCertificate(details))

	provider, err := NewProvider(
		t.Context(),
		ProviderConfig{
			Store: store,
			Lego:  map[string]*LegoSupplierConfig{"lego": unavailableLegoConfig(t)},
			PreferredSuppliers: [][]string{
				{"lego"},
				{"selfsigned"},
			},
		},
	)
	require.NoError(t, err)

	cert, err := provider.GetCertificate(t.Context(), "lego", "example.com", nil)
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(details.Certificate))
	require.NotNil(t, block)
	assert.Equal(t, block.Bytes, cert.Certificate[0])
}

func Test_NewProvider_servesStoredCertificatesFromTheStore(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "certs.json")
	store, err := NewStore(storePath)
	require.NoError(t, err)

	provider, err := NewProvider(
		t.Context(),
		ProviderConfig{
			Store: store,
			PreferredSuppliers: [][]string{
				{"selfsigned"},
			},
		},
	)
	require.NoError(t, err)
	_, err = provider.GetCertificate(t.Context(), "selfsigned", "example.com", nil)
	require.NoError(t, err)

	// A second provider over the same store should find the existing certificate
	reloaded, err := NewStore(storePath)
	require.NoError(t, err)
	provider2, err := NewProvider(
		t.Context(),
		ProviderConfig{
			Store: reloaded,
			PreferredSuppliers: [][]string{
				{"selfsigned"},
			},
		},
	)
	require.NoError(t, err)

	cert, err := provider2.GetExistingCertificate("selfsigned", "example.com", nil)
	require.NoError(t, err)
	assert.NotNil(t, cert)
}

func Test_NewProvider_appliesWildcardDomains(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "certs.json"))
	require.NoError(t, err)

	provider, err := NewProvider(
		t.Context(),
		ProviderConfig{
			Store: store,
			PreferredSuppliers: [][]string{
				{"selfsigned"},
			},
			WildcardDomains: []string{"example.com"},
		},
	)
	require.NoError(t, err)

	cert, err := provider.GetCertificate(t.Context(), "selfsigned", "foo.example.com", nil)
	require.NoError(t, err)
	require.NotNil(t, cert)

	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)
	assert.Equal(t, "*.example.com", leaf.Subject.CommonName)
}

func Test_ParseLegoProviders(t *testing.T) {
	defaults := LegoSupplierConfig{
		Path:                "/data/user.pem",
		DirUrl:              "https://default.example.com/",
		KeyType:             certcrypto.EC384,
		AccountKeyType:      certcrypto.EC384,
		OverallRequestLimit: 18,
		Timeout:             time.Minute,
	}

	configs, err := ParseLegoProviders(
		`name=lego;
		email=a@example.com name=other directory=https://example.net/?a=b profile=short key-type=mldsa44
			account-key-type=EC256 external-kid=kid external-hmac=aGk= overall-request-limit=3 obtain-interval=5m;`,
		defaults,
	)
	require.NoError(t, err)
	assert.Equal(
		t,
		map[string]*LegoSupplierConfig{
			"lego": &defaults,
			"other": {
				Path:                "/data/user-other.pem",
				Email:               "a@example.com",
				DirUrl:              "https://example.net/?a=b",
				Profile:             "short",
				KeyType:             certcrypto.MLDSA44,
				AccountKeyType:      certcrypto.EC256,
				ExternalAccountKid:  "kid",
				ExternalAccountHmac: "aGk=",
				OverallRequestLimit: 3,
				ObtainInterval:      5 * time.Minute,
				Timeout:             time.Minute,
			},
		},
		configs,
	)
}

func Test_ParseLegoProviders_errors(t *testing.T) {
	tests := []struct {
		name  string
		input string
		err   string
	}{
		{"no providers", " ; ", "no providers defined"},
		{"no name", "directory=https://example.com/", "must have a name"},
		{"duplicate name", "name=a; name=a", "defined more than once"},
		{"reserved name", "name=selfsigned", "reserved"},
		{"name with a path", "name=../a", "invalid provider name"},
		{"name with a plus", "name=a+b", "invalid provider name"},
		{"unknown setting", "name=a colour=red", `unknown setting "colour"`},
		{"duplicate setting", "name=a email=b email=c", "more than once"},
		{"setting without a value", "name=a email=", "key=value"},
		{"bad key type", "name=a key-type=b", "invalid key-type"},
		{"bad account key type", "name=a account-key-type=b", "invalid account-key-type"},
		{"bad request limit", "name=a overall-request-limit=b", "invalid overall-request-limit"},
		{"bad obtain interval", "name=a obtain-interval=b", "invalid obtain-interval"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseLegoProviders(tt.input, LegoSupplierConfig{})
			assert.ErrorContains(t, err, tt.err)
		})
	}
}

// unavailableLegoConfig returns config for a lego supplier whose ACME server never responds successfully.
func unavailableLegoConfig(t *testing.T) *LegoSupplierConfig {
	directory := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
		),
	)
	t.Cleanup(directory.Close)

	return &LegoSupplierConfig{
		Path:           filepath.Join(t.TempDir(), "user.pem"),
		DirUrl:         directory.URL,
		AccountKeyType: certcrypto.EC384,
	}
}
