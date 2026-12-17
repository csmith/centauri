package certificate

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/certcrypto"
	legocert "github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/registration"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
	"golang.org/x/time/rate"
)

func Test_acmeUser_load_generatesKeyIfFileIsMissing(t *testing.T) {
	user := &acmeUser{keyType: certcrypto.EC384}
	require.NoError(t, user.load(filepath.Join(t.TempDir(), "user.json")))
	assert.NotNil(t, user.GetPrivateKey())
}

func Test_acmeUser_load_errorsIfFileIsUnreadable(t *testing.T) {
	user := &acmeUser{keyType: certcrypto.EC384}
	err := user.load(t.TempDir())
	assert.Error(t, err)
}

func Test_acmeUser_load_errorsIfFileCantBeUnmarshalled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "user.json")
	_ = os.WriteFile(path, []byte("{invalid json"), 0600)

	user := &acmeUser{keyType: certcrypto.EC384}
	err := user.load(path)
	assert.Error(t, err)
}

func Test_acmeUser_load_errorsIfKeyCantBeParsed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "user.json")
	_ = os.WriteFile(path, []byte(`{"key": "nope"}`), 0600)

	user := &acmeUser{keyType: certcrypto.EC384}
	err := user.load(path)
	assert.Error(t, err)
}

func Test_acmeUser_load_restoresSavedKey(t *testing.T) {
	privateKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	marshalled, err := json.Marshal(string(certcrypto.PEMEncode(privateKey)))
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "user.json")
	_ = os.WriteFile(path, []byte(`{"key": `+string(marshalled)+`}`), 0600)

	user := &acmeUser{keyType: certcrypto.EC384}
	require.NoError(t, user.load(path))

	assert.Equal(t, privateKey, user.key)
}

type fakeRegistrar struct {
	res        *acme.ExtendedAccount
	err        error
	opts       registration.RegisterOptions
	eabOpts    registration.RegisterEABOptions
	registered bool
	updated    bool

	rolloverErr error
	rolledOver  crypto.Signer
}

func (f *fakeRegistrar) KeyRollover(_ context.Context, newKey crypto.Signer) error {
	f.rolledOver = newKey
	return f.rolloverErr
}

func (f *fakeRegistrar) Register(
	ctx context.Context,
	options registration.RegisterOptions,
) (*acme.ExtendedAccount, error) {
	f.opts = options
	f.registered = true
	return f.res, f.err
}

func (f *fakeRegistrar) RegisterWithExternalAccountBinding(
	ctx context.Context,
	options registration.RegisterEABOptions,
) (*acme.ExtendedAccount, error) {
	f.eabOpts = options
	f.registered = true
	return f.res, f.err
}

func (f *fakeRegistrar) UpdateRegistration(
	ctx context.Context,
	options registration.RegisterOptions,
) (*acme.ExtendedAccount, error) {
	f.opts = options
	f.updated = true
	return f.res, f.err
}

func Test_acmeUser_registerAndSave_errorsIfRegistrarErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "user.json")
	r := &fakeRegistrar{
		err: errors.New("denied"),
	}
	privateKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	user := &acmeUser{keyType: certcrypto.EC384, key: privateKey}
	require.Error(t, user.registerAndSave(t.Context(), r, path))
	assert.True(t, r.opts.TermsOfServiceAgreed)
}

func Test_acmeUser_registerAndSave_updatesRegistrationResource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "user.json")
	r := &fakeRegistrar{
		res: &acme.ExtendedAccount{Location: "https://example.com/acme/reg/1"},
	}
	privateKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	user := &acmeUser{keyType: certcrypto.EC384, key: privateKey}
	require.NoError(t, user.registerAndSave(t.Context(), r, path))
	assert.NotNil(t, user.account)
	assert.Equal(t, r.res.Location, user.GetRegistration().Location)
}

func Test_acmeUser_registerAndSave_keepsAccountIfSaveFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "user.json")
	r := &fakeRegistrar{
		res: &acme.ExtendedAccount{Location: "https://example.com/acme/reg/1"},
	}
	privateKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	user := &acmeUser{keyType: certcrypto.EC384, key: privateKey}
	require.NoError(t, user.registerAndSave(t.Context(), r, path))
	assert.Equal(t, r.res, user.GetRegistration())
}

func Test_acmeUser_registerAndSave_writesDetailsToDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "user.json")
	r := &fakeRegistrar{
		res: &acme.ExtendedAccount{Location: "https://example.com/acme/reg/1"},
	}

	privateKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	user := &acmeUser{
		email:     "test@example.com",
		directory: "https://ca.example.com/directory",
		key:       privateKey,
		keyType:   certcrypto.EC384,
	}
	require.NoError(t, user.registerAndSave(t.Context(), r, path))

	newUser := &acmeUser{
		keyType:   certcrypto.EC384,
		email:     "test@example.com",
		directory: "https://ca.example.com/directory",
	}
	require.NoError(t, newUser.load(path))
	assert.Equal(t, user, newUser)
}

// savedAccount saves a registered account for the given email and directory, returning its path and key.
func savedAccount(t *testing.T, email, directory string) (string, crypto.Signer) {
	path := filepath.Join(t.TempDir(), "user.json")
	privateKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	user := &acmeUser{keyType: certcrypto.EC384, email: email, directory: directory, key: privateKey}
	r := &fakeRegistrar{
		res: &acme.ExtendedAccount{Location: "https://ca.example.com/acme/reg/1"},
	}
	require.NoError(t, user.registerAndSave(t.Context(), r, path))
	return path, privateKey
}

func Test_acmeUser_ensureAccount_keepsAccountForSameDirectoryAndEmail(t *testing.T) {
	path, _ := savedAccount(t, "test@example.com", "https://ca.example.com/directory")

	user := &acmeUser{
		keyType:   certcrypto.EC384,
		email:     "test@example.com",
		directory: "https://ca.example.com/directory",
	}
	require.NoError(t, user.load(path))

	r := &fakeRegistrar{err: errors.New("should not be called")}
	require.NoError(t, user.ensureAccount(t.Context(), r, path))
	assert.False(t, r.registered)
	assert.False(t, r.updated)
	assert.Equal(t, "https://ca.example.com/acme/reg/1", user.GetRegistration().Location)
}

func Test_acmeUser_ensureAccount_registersWithSameKeyWhenDirectoryChanges(t *testing.T) {
	path, key := savedAccount(t, "test@example.com", "https://staging.example.com/directory")

	user := &acmeUser{
		keyType:   certcrypto.EC384,
		email:     "test@example.com",
		directory: "https://prod.example.com/directory",
	}
	require.NoError(t, user.load(path))
	assert.Nil(t, user.GetRegistration())
	assert.Equal(t, key, user.GetPrivateKey())

	r := &fakeRegistrar{
		res: &acme.ExtendedAccount{Location: "https://prod.example.com/acme/reg/2"},
	}
	require.NoError(t, user.ensureAccount(t.Context(), r, path))
	assert.True(t, r.registered)
	assert.Equal(t, "https://prod.example.com/acme/reg/2", user.GetRegistration().Location)

	reloaded := &acmeUser{
		keyType:   certcrypto.EC384,
		email:     "test@example.com",
		directory: "https://prod.example.com/directory",
	}
	require.NoError(t, reloaded.load(path))
	require.NotNil(t, reloaded.GetRegistration())
	assert.Equal(t, "https://prod.example.com/acme/reg/2", reloaded.GetRegistration().Location)
}

func Test_acmeUser_ensureAccount_keepsAccountAndSavesDirectoryWhenSavedDirectoryIsUnknown(t *testing.T) {
	privateKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	legacy, err := json.Marshal(map[string]any{
		"email":        "test@example.com",
		"registration": map[string]string{"uri": "https://old.example.com/reg/1"},
		"key":          string(certcrypto.PEMEncode(privateKey)),
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "user.json")
	require.NoError(t, os.WriteFile(path, legacy, 0600))

	user := &acmeUser{
		keyType:   certcrypto.EC384,
		email:     "test@example.com",
		directory: "https://ca.example.com/directory",
	}
	require.NoError(t, user.load(path))

	r := &fakeRegistrar{err: errors.New("should not be called")}
	require.NoError(t, user.ensureAccount(t.Context(), r, path))
	assert.False(t, r.registered)
	assert.False(t, r.updated)
	assert.Equal(t, "https://old.example.com/reg/1", user.GetRegistration().Location)

	reloaded := &acmeUser{
		keyType:   certcrypto.EC384,
		email:     "test@example.com",
		directory: "https://other.example.com/directory",
	}
	require.NoError(t, reloaded.load(path))
	assert.Nil(t, reloaded.GetRegistration())
}

func Test_acmeUser_ensureAccount_updatesContactWhenEmailChanges(t *testing.T) {
	path, _ := savedAccount(t, "old@example.com", "https://ca.example.com/directory")

	user := &acmeUser{
		keyType:   certcrypto.EC384,
		email:     "new@example.com",
		directory: "https://ca.example.com/directory",
	}
	require.NoError(t, user.load(path))
	assert.Equal(t, "new@example.com", user.GetEmail())

	r := &fakeRegistrar{
		res: &acme.ExtendedAccount{Location: "https://ca.example.com/acme/reg/1"},
	}
	require.NoError(t, user.ensureAccount(t.Context(), r, path))
	assert.True(t, r.updated)
	assert.False(t, r.registered)

	r = &fakeRegistrar{err: errors.New("should not be called")}
	reloaded := &acmeUser{
		keyType:   certcrypto.EC384,
		email:     "new@example.com",
		directory: "https://ca.example.com/directory",
	}
	require.NoError(t, reloaded.load(path))
	require.NoError(t, reloaded.ensureAccount(t.Context(), r, path))
	assert.False(t, r.updated)
}

func Test_acmeUser_ensureAccount_errorsIfUpdateFails(t *testing.T) {
	path, _ := savedAccount(t, "old@example.com", "https://ca.example.com/directory")

	user := &acmeUser{
		keyType:   certcrypto.EC384,
		email:     "new@example.com",
		directory: "https://ca.example.com/directory",
	}
	require.NoError(t, user.load(path))

	r := &fakeRegistrar{err: errors.New("denied")}
	assert.Error(t, user.ensureAccount(t.Context(), r, path))
}

func Test_acmeUser_registerAndSave_callsRegisterWithEabBindingWhenEabCredentialsConfigured(t *testing.T) {
	path := filepath.Join(t.TempDir(), "user.json")
	r := &fakeRegistrar{
		res: &acme.ExtendedAccount{Location: "https://example.com/acme/reg/1"},
	}
	privateKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	user := &acmeUser{
		key:     privateKey,
		eabKid:  "kid",
		eabHmac: "hmac",
	}
	require.NoError(t, user.registerAndSave(t.Context(), r, path))
	assert.NotNil(t, user.account)
	assert.True(t, r.eabOpts.TermsOfServiceAgreed)
	assert.Equal(t, "kid", r.eabOpts.Kid)
	assert.Equal(t, "hmac", r.eabOpts.HmacEncoded)
	assert.Empty(t, r.opts.TermsOfServiceAgreed)
}

func Test_acmeUser_registerAndSave_returnsErrorIfEabRegisterFailsWithEabCredentialsConfigured(t *testing.T) {
	path := filepath.Join(t.TempDir(), "user.json")
	r := &fakeRegistrar{
		err: errors.New("denied"),
	}
	privateKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	user := &acmeUser{
		key:     privateKey,
		eabKid:  "kid",
		eabHmac: "hmac",
	}
	require.Error(t, user.registerAndSave(t.Context(), r, path))
	assert.True(t, r.eabOpts.TermsOfServiceAgreed)
	assert.Equal(t, "kid", r.eabOpts.Kid)
	assert.Empty(t, r.opts.TermsOfServiceAgreed)
}

type fakeCertifier struct {
	request         legocert.ObtainRequest
	resource        *legocert.Resource
	bundle          []byte
	rawResponse     []byte
	response        *ocsp.Response
	ocspErr         error
	obtainErr       error
	renewalInfoCert *x509.Certificate
	renewalInfoRes  *legocert.RenewalInfo
	renewalInfoErr  error
}

func (f *fakeCertifier) GetOCSP(ctx context.Context, bundle []byte) ([]byte, *ocsp.Response, error) {
	f.bundle = bundle
	return f.rawResponse, f.response, f.ocspErr
}

func (f *fakeCertifier) Obtain(ctx context.Context, request legocert.ObtainRequest) (*legocert.Resource, error) {
	f.request = request
	return f.resource, f.obtainErr
}

func (f *fakeCertifier) GetRenewalInfo(ctx context.Context, cert *x509.Certificate) (*legocert.RenewalInfo, error) {
	f.renewalInfoCert = cert
	return f.renewalInfoRes, f.renewalInfoErr
}

func Test_Supplier_GetCertificate_passesDetailsToCertifier(t *testing.T) {
	c := &fakeCertifier{
		obtainErr: errors.New("denied"),
	}
	s := &LegoSupplier{
		certifier:     c,
		keyType:       certcrypto.EC384,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}

	_, _ = s.GetCertificate(t.Context(), "example.com", []string{"alt.example.com", "example.net"}, true)
	assert.Equal(t, []string{"example.com", "alt.example.com", "example.net"}, c.request.Domains)
	assert.True(t, c.request.Bundle)
	assert.True(t, c.request.MustStaple)
	assert.Equal(t, certcrypto.EC384, c.request.KeyType)
}

func Test_Supplier_GetCertificate_passesProfileToCertifier(t *testing.T) {
	c := &fakeCertifier{
		obtainErr: errors.New("denied"),
	}
	s := &LegoSupplier{
		certifier:     c,
		profile:       "shortlived",
		keyType:       certcrypto.EC384,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}

	_, _ = s.GetCertificate(t.Context(), "example.com", nil, false)
	assert.Equal(t, "shortlived", c.request.Profile)
}

func Test_Supplier_GetCertificate_returnsErrorIfObtainFails(t *testing.T) {
	c := &fakeCertifier{
		obtainErr: errors.New("denied"),
	}
	s := &LegoSupplier{
		certifier:     c,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}

	_, err := s.GetCertificate(t.Context(), "example.com", []string{"alt.example.com", "example.net"}, true)
	assert.Error(t, err)
}

func Test_Supplier_GetCertificate_returnsErrorIfCertificateCantBeParsed(t *testing.T) {
	c := &fakeCertifier{
		resource: &legocert.Resource{Certificate: []byte("not a pem")},
	}
	s := &LegoSupplier{
		certifier:     c,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}

	_, err := s.GetCertificate(t.Context(), "example.com", []string{"alt.example.com", "example.net"}, true)
	assert.Error(t, err)
}

func Test_Supplier_GetCertificate_returnsErrorIfStaplingFailsWhenEnabled(t *testing.T) {
	privateKey, _ := certcrypto.GeneratePrivateKey(certcrypto.RSA2048)
	pemCert, _ := certcrypto.GeneratePemCert(privateKey.(*rsa.PrivateKey), "example.com", nil)

	c := &fakeCertifier{
		resource: &legocert.Resource{Certificate: pemCert},
		ocspErr:  errors.New("denied"),
	}
	s := &LegoSupplier{
		certifier:     c,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}

	_, err := s.GetCertificate(t.Context(), "example.com", []string{"alt.example.com", "example.net"}, true)
	assert.Error(t, err)
}

func Test_Supplier_GetCertificate_doesNotTryToStapleIfDisabled(t *testing.T) {
	privateKey, _ := certcrypto.GeneratePrivateKey(certcrypto.RSA2048)
	pemCert, _ := certcrypto.GeneratePemCert(privateKey.(*rsa.PrivateKey), "example.com", nil)

	c := &fakeCertifier{
		resource: &legocert.Resource{Certificate: pemCert},
		ocspErr:  errors.New("denied"),
	}
	s := &LegoSupplier{
		certifier:     c,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}

	cert, err := s.GetCertificate(t.Context(), "example.com", []string{"alt.example.com", "example.net"}, false)
	require.NoError(t, err)
	assert.EqualValues(t, cert.Certificate, pemCert)
}

func Test_Supplier_GetCertificate_returnsCertificateDetails(t *testing.T) {
	privateKey, _ := certcrypto.GeneratePrivateKey(certcrypto.RSA2048)
	pemCert, _ := certcrypto.GeneratePemCert(privateKey.(*rsa.PrivateKey), "example.com", nil)
	realCert, _ := certcrypto.ParsePEMCertificate(pemCert)

	c := &fakeCertifier{
		resource: &legocert.Resource{
			Certificate:       pemCert,
			PrivateKey:        []byte("private key"),
			IssuerCertificate: []byte("issuer"),
		},
		rawResponse: []byte("raw"),
		response: &ocsp.Response{
			Status:     ocsp.Good,
			NextUpdate: time.Now().Add(time.Hour),
		},
	}
	s := &LegoSupplier{
		certifier:     c,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}

	cert, err := s.GetCertificate(t.Context(), "example.com", []string{"alt.example.com", "example.net"}, true)
	require.NoError(t, err)
	assert.EqualValues(t, cert.Certificate, pemCert)
	assert.Equal(t, "issuer", cert.Issuer)
	assert.Equal(t, "private key", cert.PrivateKey)
	assert.Equal(t, "example.com", cert.Subject)
	assert.Equal(t, []string{"alt.example.com", "example.net"}, cert.AltNames)
	assert.Equal(t, cert.NotBefore, realCert.NotBefore)
	assert.Equal(t, cert.NotAfter, realCert.NotAfter)
	assert.EqualValues(t, "raw", cert.OcspResponse)
	assert.Equal(t, cert.NextOcspUpdate, c.response.NextUpdate)
}

func Test_Supplier_UpdateStaple_errorsIfStaplerErrors(t *testing.T) {
	s := &LegoSupplier{
		certifier: &fakeCertifier{
			ocspErr: errors.New("denied"),
		},
	}
	assert.Error(t, s.UpdateStaple(t.Context(), &Details{Certificate: "cert"}))
}

func Test_Supplier_UpdateStaple_errorsIfStaplerReturnsNil(t *testing.T) {
	s := &LegoSupplier{
		certifier: &fakeCertifier{
			response: nil,
		},
	}
	assert.Error(t, s.UpdateStaple(t.Context(), &Details{Certificate: "cert"}))
}

func Test_Supplier_UpdateStaple_errorsIfStaplerReturnStatusOtherTHanGood(t *testing.T) {
	s := &LegoSupplier{
		certifier: &fakeCertifier{
			response: &ocsp.Response{Status: ocsp.Revoked},
		},
	}
	assert.Error(t, s.UpdateStaple(t.Context(), &Details{Certificate: "cert"}))
}

func Test_Supplier_UpdateStaple_passesCertToStapler(t *testing.T) {
	c := &fakeCertifier{}
	s := &LegoSupplier{
		certifier:     c,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}
	_ = s.UpdateStaple(t.Context(), &Details{Certificate: "cert"})
	assert.EqualValues(t, "cert", c.bundle)
}

func Test_Supplier_UpdateStaple_updatesOcspDetails(t *testing.T) {
	c := &fakeCertifier{
		rawResponse: []byte("raw"),
		response: &ocsp.Response{
			Status:     ocsp.Good,
			NextUpdate: time.Now().Add(time.Hour),
		},
	}
	s := &LegoSupplier{
		certifier:     c,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}

	cert := &Details{Certificate: "cert"}
	require.NoError(t, s.UpdateStaple(t.Context(), cert))
	assert.Equal(t, c.response.NextUpdate, cert.NextOcspUpdate)
	assert.Equal(t, c.rawResponse, cert.OcspResponse)
}

func Test_Supplier_UpdateRenewalInfo_errorsIfCertificateCantBeParsed(t *testing.T) {
	s := &LegoSupplier{
		certifier: &fakeCertifier{},
	}
	err := s.UpdateRenewalInfo(t.Context(), &Details{Certificate: "not a pem"})
	assert.Error(t, err)
}

func Test_Supplier_UpdateRenewalInfo_returnsNilIfServerDoesNotSupportARI(t *testing.T) {
	privateKey, _ := certcrypto.GeneratePrivateKey(certcrypto.RSA2048)
	pemCert, _ := certcrypto.GeneratePemCert(privateKey.(*rsa.PrivateKey), "example.com", nil)

	c := &fakeCertifier{
		renewalInfoErr: api.ErrNoARI,
	}
	s := &LegoSupplier{
		certifier:     c,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}

	cert := &Details{Certificate: string(pemCert)}
	err := s.UpdateRenewalInfo(t.Context(), cert)
	require.NoError(t, err)
	assert.True(t, cert.AriRenewalTime.IsZero(), "should not set renewal time when ARI not supported")
}

func Test_Supplier_UpdateRenewalInfo_returnsErrorIfGetRenewalInfoFails(t *testing.T) {
	privateKey, _ := certcrypto.GeneratePrivateKey(certcrypto.RSA2048)
	pemCert, _ := certcrypto.GeneratePemCert(privateKey.(*rsa.PrivateKey), "example.com", nil)

	c := &fakeCertifier{
		renewalInfoErr: errors.New("some other error"),
	}
	s := &LegoSupplier{
		certifier:     c,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}

	err := s.UpdateRenewalInfo(t.Context(), &Details{Certificate: string(pemCert)})
	assert.Error(t, err)
}

func Test_Supplier_UpdateRenewalInfo_passesCertToCertifier(t *testing.T) {
	privateKey, _ := certcrypto.GeneratePrivateKey(certcrypto.RSA2048)
	pemCert, _ := certcrypto.GeneratePemCert(privateKey.(*rsa.PrivateKey), "example.com", nil)
	expectedCert, _ := certcrypto.ParsePEMCertificate(pemCert)

	c := &fakeCertifier{
		renewalInfoRes: &legocert.RenewalInfo{
			ExtendedRenewalInfo: &acme.ExtendedRenewalInfo{
				SuggestedWindow: acme.Window{
					Start: time.Now().Add(time.Hour),
					End:   time.Now().Add(time.Hour * 2),
				},
			},
		},
	}
	s := &LegoSupplier{
		certifier:     c,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}

	_ = s.UpdateRenewalInfo(t.Context(), &Details{Certificate: string(pemCert)})
	assert.Equal(t, expectedCert, c.renewalInfoCert)
}

func Test_Supplier_UpdateRenewalInfo_updatesARIDetails(t *testing.T) {
	privateKey, _ := certcrypto.GeneratePrivateKey(certcrypto.RSA2048)
	pemCert, _ := certcrypto.GeneratePemCert(privateKey.(*rsa.PrivateKey), "example.com", nil)

	windowStart := time.Now().Add(time.Hour)
	windowEnd := time.Now().Add(time.Hour * 2)

	c := &fakeCertifier{
		renewalInfoRes: &legocert.RenewalInfo{
			ExtendedRenewalInfo: &acme.ExtendedRenewalInfo{
				SuggestedWindow: acme.Window{
					Start: windowStart,
					End:   windowEnd,
				},
				ExplanationURL: "https://example.com/explanation",
				RetryAfter:     time.Hour * 6,
			},
		},
	}
	s := &LegoSupplier{
		certifier:     c,
		obtainLimiter: rate.NewLimiter(rate.Inf, 1),
	}

	cert := &Details{Certificate: string(pemCert)}
	before := time.Now()
	require.NoError(t, s.UpdateRenewalInfo(t.Context(), cert))

	assert.Equal(t, "https://example.com/explanation", cert.AriExplanation)
	assert.True(
		t,
		cert.AriNextUpdate.After(before.Add(time.Hour*6-time.Second)),
		"AriNextUpdate should be approximately now + RetryAfter",
	)
	assert.True(
		t,
		cert.AriNextUpdate.Before(before.Add(time.Hour*6+time.Second)),
		"AriNextUpdate should be approximately now + RetryAfter",
	)
	assert.False(t, cert.AriRenewalTime.Before(windowStart), "AriRenewalTime should be >= window start")
	assert.True(t, cert.AriRenewalTime.Before(windowEnd), "AriRenewalTime should be < window end")
}

func Test_NewLegoSupplier_errorsIfParentDirectoryDoesNotExist(t *testing.T) {
	_, err := NewLegoSupplier(
		&LegoSupplierConfig{
			Path: filepath.Join(t.TempDir(), "missing", "user.pem"),
		},
	)
	assert.ErrorContains(t, err, "unable to write to path")
}

func Test_NewLegoSupplier_errorsIfUserDataDirectoryIsReadOnly(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("file permissions are not enforced when running as root")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "user.pem")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	require.NoError(t, os.Chmod(dir, 0o555))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	_, err := NewLegoSupplier(&LegoSupplierConfig{Path: path})
	assert.ErrorContains(t, err, "unable to write to path")
}

func Test_LegoSupplier_Connect_errorsIfDirectoryIsUnavailable(t *testing.T) {
	directory := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
		),
	)
	defer directory.Close()

	s, err := NewLegoSupplier(
		&LegoSupplierConfig{
			Path:           filepath.Join(t.TempDir(), "user.pem"),
			DirUrl:         directory.URL,
			AccountKeyType: certcrypto.EC384,
		},
	)
	require.NoError(t, err)

	require.Error(t, s.Connect(t.Context()))
	_, err = s.GetCertificate(t.Context(), "example.com", nil, false)
	assert.ErrorIs(t, err, errNotConnected)
}

func Test_Supplier_GetCertificate_doesNotUseObtainLimitIfNotConnected(t *testing.T) {
	s := &LegoSupplier{
		obtainLimiter: rate.NewLimiter(rate.Every(time.Hour), 1),
	}

	_, err := s.GetCertificate(t.Context(), "example.com", nil, false)
	require.ErrorIs(t, err, errNotConnected)
	assert.True(t, s.obtainLimiter.Allow())
}

func Test_Supplier_UpdateStaple_errorsIfNotConnected(t *testing.T) {
	s := &LegoSupplier{}
	assert.ErrorIs(t, s.UpdateStaple(t.Context(), &Details{}), errNotConnected)
}

func Test_Supplier_UpdateRenewalInfo_errorsIfNotConnected(t *testing.T) {
	s := &LegoSupplier{}
	assert.ErrorIs(t, s.UpdateRenewalInfo(t.Context(), &Details{}), errNotConnected)
}

func Test_ParseResolvers(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			"empty string",
			"",
			nil,
		},
		{
			"whitespace only",
			" , ,, ",
			nil,
		},
		{
			"single resolver",
			"127.0.0.1:53",
			[]string{"127.0.0.1:53"},
		},
		{
			"multiple resolvers",
			"127.0.0.1:53,8.8.8.8:53",
			[]string{"127.0.0.1:53", "8.8.8.8:53"},
		},
		{
			"multiple resolvers with whitespace",
			" 127.0.0.1:53 , 8.8.8.8:53 ",
			[]string{"127.0.0.1:53", "8.8.8.8:53"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, ParseResolvers(tt.input))
		})
	}
}

func Test_acmeUser_load_generatesKeyOfConfiguredType(t *testing.T) {
	user := &acmeUser{keyType: certcrypto.MLDSA44}
	require.NoError(t, user.load(filepath.Join(t.TempDir(), "user.json")))

	keyType, err := certcrypto.GetPrivateKeyType(user.GetPrivateKey())
	require.NoError(t, err)
	assert.Equal(t, certcrypto.MLDSA44, keyType)
}

func Test_acmeUser_ensureAccount_rollsOverKeyOfDifferentType(t *testing.T) {
	path, oldKey := savedAccount(t, "test@example.com", "https://ca.example.com/directory")

	user := &acmeUser{
		email:     "test@example.com",
		directory: "https://ca.example.com/directory",
		keyType:   certcrypto.MLDSA44,
	}
	require.NoError(t, user.load(path))

	r := &fakeRegistrar{err: errors.New("should not be called")}
	require.NoError(t, user.ensureAccount(t.Context(), r, path))
	assert.False(t, r.registered)
	require.NotNil(t, r.rolledOver)
	assert.Equal(t, r.rolledOver, user.GetPrivateKey())
	assert.NotEqual(t, oldKey, user.GetPrivateKey())

	reloaded := &acmeUser{
		keyType:   certcrypto.EC384,
		email:     "test@example.com",
		directory: "https://ca.example.com/directory",
	}
	require.NoError(t, reloaded.load(path))
	keyType, err := certcrypto.GetPrivateKeyType(reloaded.GetPrivateKey())
	require.NoError(t, err)
	assert.Equal(t, certcrypto.MLDSA44, keyType)
	assert.Equal(t, "https://ca.example.com/acme/reg/1", reloaded.GetRegistration().Location)
}

func Test_acmeUser_ensureAccount_keepsKeyIfRolloverFails(t *testing.T) {
	path, oldKey := savedAccount(t, "test@example.com", "https://ca.example.com/directory")

	user := &acmeUser{
		email:     "test@example.com",
		directory: "https://ca.example.com/directory",
		keyType:   certcrypto.EC256,
	}
	require.NoError(t, user.load(path))

	r := &fakeRegistrar{rolloverErr: errors.New("refused")}
	require.NoError(t, user.ensureAccount(t.Context(), r, path))
	assert.Equal(t, oldKey, user.GetPrivateKey())

	reloaded := &acmeUser{keyType: certcrypto.EC384}
	require.NoError(t, reloaded.load(path))
	assert.Equal(t, oldKey, reloaded.GetPrivateKey())
}

func Test_acmeUser_ensureAccount_doesNotRollOverKeyOfConfiguredType(t *testing.T) {
	path, oldKey := savedAccount(t, "test@example.com", "https://ca.example.com/directory")

	user := &acmeUser{
		email:     "test@example.com",
		directory: "https://ca.example.com/directory",
		keyType:   certcrypto.EC384,
	}
	require.NoError(t, user.load(path))

	r := &fakeRegistrar{}
	require.NoError(t, user.ensureAccount(t.Context(), r, path))
	assert.Nil(t, r.rolledOver)
	assert.Equal(t, oldKey, user.GetPrivateKey())
}

func Test_acmeUser_ensureAccount_registersWithConfiguredKeyTypeWhenDirectoryChanges(t *testing.T) {
	path, oldKey := savedAccount(t, "test@example.com", "https://staging.example.com/directory")

	user := &acmeUser{
		email:     "test@example.com",
		directory: "https://prod.example.com/directory",
		keyType:   certcrypto.EC256,
	}
	require.NoError(t, user.load(path))
	assert.NotEqual(t, oldKey, user.GetPrivateKey())

	r := &fakeRegistrar{
		res: &acme.ExtendedAccount{Location: "https://prod.example.com/acme/reg/2"},
	}
	require.NoError(t, user.ensureAccount(t.Context(), r, path))
	assert.True(t, r.registered)
	assert.Nil(t, r.rolledOver)

	keyType, err := certcrypto.GetPrivateKeyType(user.GetPrivateKey())
	require.NoError(t, err)
	assert.Equal(t, certcrypto.EC256, keyType)
}
