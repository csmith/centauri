package certificate

import (
	"context"
	_ "embed"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeStore struct {
	provider     string
	subject      string
	altNames     []string
	certificate  *Details
	savedCert    *Details
	err          error
	getErr       error
	locked       bool
	lockedOnSave bool
	lockedOnGet  bool
}

func (f *fakeStore) GetCertificate(provider string, subject string, altNames []string) (*Details, error) {
	f.lockedOnGet = f.locked && subject == f.subject && slices.Equal(altNames, f.altNames)
	f.provider = provider
	f.subject = subject
	f.altNames = altNames
	return f.certificate, f.getErr
}

func (f *fakeStore) SaveCertificate(cert *Details) error {
	f.lockedOnSave = f.locked && cert.Subject == f.subject && slices.Equal(cert.AltNames, f.altNames)
	f.savedCert = cert
	return f.err
}

func (f *fakeStore) LockCertificate(subject string, altNames []string) {
	f.subject = subject
	f.altNames = altNames
	f.locked = true
}

func (f *fakeStore) UnlockCertificate(subject string, altNames []string) {
	f.subject = subject
	f.altNames = altNames
	f.locked = false
}

type fakeSupplier struct {
	certificate     *Details
	renewalInfoCert *Details
	subject         string
	altNames        []string
	shouldStaple    bool
	directory       string
	err             error
}

func (f *fakeSupplier) GetCertificate(
	_ context.Context,
	subject string,
	altNames []string,
	shouldStaple bool,
) (*Details, error) {
	f.subject = subject
	f.altNames = altNames
	f.shouldStaple = shouldStaple
	return f.certificate, f.err
}

func (f *fakeSupplier) UpdateStaple(_ context.Context, cert *Details) error {
	f.certificate = cert
	return f.err
}

func (f *fakeSupplier) UpdateRenewalInfo(_ context.Context, cert *Details) error {
	f.renewalInfoCert = cert
	return f.err
}

func (f *fakeSupplier) MinStapleValidity() time.Duration {
	return time.Hour
}

func (f *fakeSupplier) Directory() string {
	return f.directory
}

var (
	//go:embed testdata/cert.pem
	certPem string
	//go:embed testdata/key.pem
	keyPem string
)

const ocspResponse = "Yay it worked. This is not really OCSP."

var (
	tr = true
	fs = false
)

func Test_Manager_GetCertificate_retrievesFromStoreIfValid(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 36),
		NextOcspUpdate: time.Now().Add(time.Hour * 2),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{certificate: cert}

	c, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(
		t.Context(),
		"test",
		"example.com",
		[]string{"example.net"},
	)
	require.NoError(t, err)
	assert.Equal(t, cert.Certificate, string(certcrypto.PEMEncode(certcrypto.DERCertificateBytes(c.Certificate[0]))))
	assert.Equal(t, cert.PrivateKey, string(certcrypto.PEMEncode(c.PrivateKey)))
	assert.Equal(t, cert.OcspResponse, c.OCSPStaple)
	assert.Equal(t, "example.com", store.subject)
	assert.Equal(t, []string{"example.net"}, store.altNames)
}

func Test_Manager_GetCertificate_doesNotObtainCertificateIfStoreErrors(t *testing.T) {
	store := &fakeStore{getErr: errors.New("store unavailable")}
	supplier := &fakeSupplier{
		certificate: &Details{Certificate: certPem, PrivateKey: keyPem},
	}

	_, err := NewManager(
		store,
		map[string]Supplier{"test": supplier},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(t.Context(), "test", "example.com", []string{"example.net"})
	require.ErrorIs(t, err, store.getErr)
	assert.Empty(t, supplier.subject, "should not request a certificate from the supplier")
	assert.Nil(t, store.savedCert)
}

func Test_Manager_GetCertificate_updatesStapleIfTooOld(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 36),
		NextOcspUpdate: time.Now(),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{certificate: cert}
	supplier := &fakeSupplier{}

	c, err := NewManager(
		store,
		map[string]Supplier{"test": supplier},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(
		t.Context(),
		"test",
		"example.com",
		[]string{"example.net"},
	)
	require.NoError(t, err)
	assert.Equal(t, cert.Certificate, string(certcrypto.PEMEncode(certcrypto.DERCertificateBytes(c.Certificate[0]))))
	assert.Equal(t, cert.PrivateKey, string(certcrypto.PEMEncode(c.PrivateKey)))
	assert.Equal(t, cert.OcspResponse, c.OCSPStaple)
	assert.Equal(t, cert, supplier.certificate, "should pass certificate to supplier")
	assert.Equal(t, cert, store.savedCert, "should save updated cert")
	assert.Equal(t, "example.com", store.subject)
	assert.Equal(t, []string{"example.net"}, store.altNames)
}

func Test_Manager_GetCertificate_ignoresStapleIfCertDoesntRequire(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 36),
		NextOcspUpdate: time.Now(),
		AriNextUpdate:  time.Now().Add(time.Hour),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &fs,
	}

	store := &fakeStore{certificate: cert}
	supplier := &fakeSupplier{}

	c, err := NewManager(
		store,
		map[string]Supplier{"test": supplier},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(
		t.Context(),
		"test",
		"example.com",
		[]string{"example.net"},
	)
	require.NoError(t, err)
	assert.Equal(t, cert.Certificate, string(certcrypto.PEMEncode(certcrypto.DERCertificateBytes(c.Certificate[0]))))
	assert.Equal(t, cert.PrivateKey, string(certcrypto.PEMEncode(c.PrivateKey)))
	assert.Equal(t, cert.OcspResponse, c.OCSPStaple)
	assert.Nil(t, supplier.certificate, "should not pass certificate to supplier for stapling")
	assert.Equal(t, "example.com", store.subject)
	assert.Equal(t, []string{"example.net"}, store.altNames)
}

func Test_Manager_GetCertificate_returnsErrorIfStaplingFails(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 36),
		NextOcspUpdate: time.Now(),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{certificate: cert}

	_, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{err: errors.New("oops")},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(t.Context(), "test", "example.com", []string{"example.net"})
	require.Error(t, err)
}

func Test_Manager_GetCertificate_returnsErrorIfSavingAfterStaplingFails(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 36),
		NextOcspUpdate: time.Now(),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{certificate: cert, err: errors.New("oops")}

	_, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(
		t.Context(),
		"test",
		"example.com",
		[]string{"example.net"},
	)
	require.Error(t, err)
}

func Test_Manager_GetCertificate_obtainsCertificateIfMissing(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 2),
		NextOcspUpdate: time.Now().Add(time.Hour * 2),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{}
	supplier := &fakeSupplier{certificate: cert}

	c, err := NewManager(
		store,
		map[string]Supplier{"test": supplier},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(
		t.Context(),
		"test",
		"example.com",
		[]string{"example.net"},
	)
	require.NoError(t, err)
	assert.Equal(t, cert.Certificate, string(certcrypto.PEMEncode(certcrypto.DERCertificateBytes(c.Certificate[0]))))
	assert.Equal(t, cert.PrivateKey, string(certcrypto.PEMEncode(c.PrivateKey)))
	assert.Equal(t, cert.OcspResponse, c.OCSPStaple)
	assert.Equal(t, cert, store.savedCert, "should save new cert")
	assert.Equal(t, "test", store.savedCert.Provider, "should set provider on saved cert")
	assert.Equal(t, "test", store.provider, "should pass resolved provider to store")
	assert.Equal(t, "example.com", supplier.subject)
	assert.Equal(t, []string{"example.net"}, supplier.altNames)
}

func Test_Manager_GetCertificate_updatesARIWhenObtaining(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 2),
		NextOcspUpdate: time.Now().Add(time.Hour * 2),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{}
	supplier := &fakeSupplier{certificate: cert}

	_, err := NewManager(
		store,
		map[string]Supplier{"test": supplier},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(
		t.Context(),
		"test",
		"example.com",
		[]string{"example.net"},
	)
	require.NoError(t, err)
	assert.Equal(t, cert, supplier.renewalInfoCert, "should call UpdateRenewalInfo with new certificate")
}

func Test_Manager_GetCertificate_obtainsCertificateIfValidityTooShort(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now(),
		NextOcspUpdate: time.Now().Add(time.Hour * 2),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{certificate: cert}
	supplier := &fakeSupplier{certificate: cert}

	c, err := NewManager(
		store,
		map[string]Supplier{"test": supplier},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(
		t.Context(),
		"test",
		"example.com",
		[]string{"example.net"},
	)
	require.NoError(t, err)
	assert.Equal(t, cert.Certificate, string(certcrypto.PEMEncode(certcrypto.DERCertificateBytes(c.Certificate[0]))))
	assert.Equal(t, cert.PrivateKey, string(certcrypto.PEMEncode(c.PrivateKey)))
	assert.Equal(t, cert.OcspResponse, c.OCSPStaple)
	assert.Equal(t, cert, store.savedCert, "should save new cert")
	assert.Equal(t, "example.com", supplier.subject)
	assert.Equal(t, []string{"example.net"}, supplier.altNames)
}

func Test_Manager_GetCertificate_updatesARIIfStale(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 36),
		NextOcspUpdate: time.Now().Add(time.Hour * 2),
		AriNextUpdate:  time.Now().Add(-time.Hour), // ARI is stale
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &fs,
	}

	store := &fakeStore{certificate: cert}
	supplier := &fakeSupplier{}

	_, err := NewManager(
		store,
		map[string]Supplier{"test": supplier},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(
		t.Context(),
		"test",
		"example.com",
		[]string{"example.net"},
	)
	require.NoError(t, err)
	assert.Equal(t, cert, supplier.renewalInfoCert, "should call UpdateRenewalInfo with certificate")
	assert.Equal(t, cert, store.savedCert, "should save certificate after ARI update")
}

func Test_Manager_GetCertificate_obtainsCertificateIfARISaysRenew(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 36),
		NextOcspUpdate: time.Now().Add(time.Hour * 2),
		AriRenewalTime: time.Now().Add(-time.Hour), // ARI says renew now
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{certificate: cert}
	supplier := &fakeSupplier{certificate: cert}

	c, err := NewManager(
		store,
		map[string]Supplier{"test": supplier},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(
		t.Context(),
		"test",
		"example.com",
		[]string{"example.net"},
	)
	require.NoError(t, err)
	assert.Equal(t, cert.Certificate, string(certcrypto.PEMEncode(certcrypto.DERCertificateBytes(c.Certificate[0]))))
	assert.Equal(t, cert.PrivateKey, string(certcrypto.PEMEncode(c.PrivateKey)))
	assert.Equal(t, cert.OcspResponse, c.OCSPStaple)
	assert.Equal(t, cert, store.savedCert, "should save new cert")
	assert.Equal(t, "example.com", supplier.subject)
	assert.Equal(t, []string{"example.net"}, supplier.altNames)
}

// issuingSupplier takes 30 seconds to issue each certificate, and doesn't support ARI.
type issuingSupplier struct {
	fakeSupplier
	lifetime time.Duration
	issued   []*Details
}

func (i *issuingSupplier) GetCertificate(
	_ context.Context,
	subject string,
	altNames []string,
	_ bool,
) (*Details, error) {
	time.Sleep(30 * time.Second)
	cert := &Details{
		Subject:        subject,
		AltNames:       altNames,
		NotBefore:      time.Now(),
		NotAfter:       time.Now().Add(i.lifetime),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		requiresStaple: &fs,
	}
	i.issued = append(i.issued, cert)
	return cert, nil
}

func (i *issuingSupplier) UpdateRenewalInfo(_ context.Context, cert *Details) error {
	cert.AriNextUpdate = cert.NotAfter
	return nil
}

func Test_Manager_GetCertificate_renewsShortLivedCertificatesOnceBeforeExpiry(t *testing.T) {
	const checkInterval = 12 * time.Hour
	for _, hours := range []int{14, 16, 20, 24, 30, 37, 48, 72} {
		lifetime := time.Duration(hours) * time.Hour
		t.Run(lifetime.String(), func(t *testing.T) {
			// Routes can be added at any point between two checks.
			for untilCheck := time.Hour; untilCheck <= checkInterval; untilCheck += time.Hour {
				synctest.Test(t, func(t *testing.T) {
					store, err := NewStore(filepath.Join(t.TempDir(), "certs.json"))
					require.NoError(t, err)
					supplier := &issuingSupplier{lifetime: lifetime}
					manager := NewManager(
						store,
						map[string]Supplier{
							"test": supplier,
						},
						[][]string{
							{"test"},
						},
						false,
					)

					// Several routes can share a certificate, so each check can look it up more than once.
					check := func() {
						before := len(supplier.issued)
						for range 3 {
							_, err := manager.GetCertificate(t.Context(), "test", "*.example.com", nil)
							require.NoError(t, err)
						}
						require.LessOrEqual(t, len(supplier.issued), before+1, "renewed more than once in a check")
					}

					start := time.Now()
					check()
					for due := untilCheck; due < 7*24*time.Hour; due += checkInterval {
						time.Sleep(time.Until(start.Add(due)))
						previous := supplier.issued[len(supplier.issued)-1]
						check()
						require.True(
							t,
							previous.ValidFor(0),
							"expired before it was replaced, added %s before check",
							untilCheck,
						)
					}
				})
			}
		})
	}
}

func Test_Manager_GetCertificate_checksDirectory(t *testing.T) {
	tests := []struct {
		name     string
		recorded string
		replaced bool
		saved    bool
	}{
		{"same directory", "https://new.example.com/", false, false},
		{"different directory", "https://old.example.com/", true, true},
		{"no recorded directory", "", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			details := func() *Details {
				return &Details{
					NotBefore:      time.Now().Add(time.Hour * -36),
					NotAfter:       time.Now().Add(time.Hour * 36),
					AriNextUpdate:  time.Now().Add(time.Hour),
					Certificate:    certPem,
					PrivateKey:     keyPem,
					requiresStaple: &fs,
				}
			}
			stored := details()
			stored.Directory = tt.recorded
			store := &fakeStore{certificate: stored}
			supplier := &fakeSupplier{certificate: details(), directory: "https://new.example.com/"}

			_, err := NewManager(
				store,
				map[string]Supplier{
					"test": supplier,
				},
				[][]string{
					{"test"},
				},
				false,
			).GetCertificate(t.Context(), "test", "example.com", nil)
			require.NoError(t, err)

			assert.Equal(t, tt.replaced, supplier.subject != "")
			if tt.saved {
				require.NotNil(t, store.savedCert)
				assert.Equal(t, "https://new.example.com/", store.savedCert.Directory)
			} else {
				assert.Nil(t, store.savedCert)
			}
		})
	}
}

func Test_Manager_GetExistingCertificate_returnsCertificateFromAnotherDirectory(t *testing.T) {
	c, err := NewManager(
		&fakeStore{
			certificate: &Details{
				Directory:      "https://old.example.com/",
				NotAfter:       time.Now().Add(time.Hour * 36),
				Certificate:    certPem,
				PrivateKey:     keyPem,
				requiresStaple: &fs,
			},
		},
		map[string]Supplier{
			"test": &fakeSupplier{directory: "https://new.example.com/"},
		},
		[][]string{
			{"test"},
		},
		false,
	).GetExistingCertificate("test", "example.com", nil)
	require.NoError(t, err)
	assert.NotNil(t, c)
}

func Test_Manager_GetCertificate_returnsErrorIfSupplierFails(t *testing.T) {
	store := &fakeStore{}

	_, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{err: errors.New("oops")},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(t.Context(), "test", "example.com", []string{"example.net"})
	require.Error(t, err)
}

func Test_Manager_GetCertificate_returnsErrorIfSavingNewCertFails(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 2),
		NextOcspUpdate: time.Now().Add(time.Hour * 2),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{err: errors.New("oops")}

	_, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{certificate: cert},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(t.Context(), "test", "example.com", []string{"example.net"})
	require.Error(t, err)
}

func Test_Manager_GetCertificate_usesNamedSupplier(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 2),
		NextOcspUpdate: time.Now().Add(time.Hour * 2),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{}
	supplier := &fakeSupplier{certificate: cert}

	c, err := NewManager(
		store,
		map[string]Supplier{
			"test":  supplier,
			"other": &fakeSupplier{},
		},
		[][]string{
			{"other"},
		},
		true,
	).GetCertificate(t.Context(), "test", "example.com", []string{"example.net"})
	require.NoError(t, err)
	assert.Equal(t, cert.Certificate, string(certcrypto.PEMEncode(certcrypto.DERCertificateBytes(c.Certificate[0]))))
	assert.Equal(t, cert.PrivateKey, string(certcrypto.PEMEncode(c.PrivateKey)))
	assert.Equal(t, cert.OcspResponse, c.OCSPStaple)
	assert.Equal(t, cert, store.savedCert, "should save new cert")
	assert.Equal(t, "test", store.savedCert.Provider, "should set provider on saved cert")
	assert.Equal(t, "example.com", supplier.subject)
	assert.Equal(t, []string{"example.net"}, supplier.altNames)
}

func Test_Manager_GetCertificate_errorsIfSupplierNotFound(t *testing.T) {

	_, err := NewManager(
		&fakeStore{},
		map[string]Supplier{
			"test":  &fakeSupplier{},
			"other": &fakeSupplier{},
		},
		[][]string{
			{"other"},
		},
		true,
	).GetCertificate(t.Context(), "another", "example.com", []string{"example.net"})
	require.Error(t, err)
}

func Test_Manager_Suppliers(t *testing.T) {
	preference := [][]string{
		{"missing"},
		{"a", "missing", "b"},
		{"c"},
	}
	tests := []struct {
		name       string
		preference [][]string
		preferred  []string
		want       []string
	}{
		{
			"uses available suppliers from first preference with any",
			preference,
			nil,
			[]string{"a", "b"},
		},
		{
			"preferred suppliers override preference",
			preference,
			[]string{"c", "a"},
			[]string{"c", "a"},
		},
		{
			"missing preferred suppliers are left out",
			preference,
			[]string{"missing", "c"},
			[]string{"c"},
		},
		{
			"preference isn't used if preferred suppliers are missing",
			preference,
			[]string{"missing"},
			nil,
		},
		{
			"no suppliers available",
			[][]string{
				{"missing"},
			},
			nil,
			nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager := NewManager(
				&fakeStore{},
				map[string]Supplier{
					"a": &fakeSupplier{},
					"b": &fakeSupplier{},
					"c": &fakeSupplier{},
				},
				tt.preference,
				false,
			)
			assert.Equal(t, tt.want, manager.Suppliers(tt.preferred))
		})
	}
}

func Test_Manager_GetCertificate_acquiresLockWhenGettingCert(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 36),
		NextOcspUpdate: time.Now().Add(time.Hour * 2),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{certificate: cert}

	_, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(
		t.Context(),
		"test",
		"example.com",
		[]string{"example.net"},
	)
	require.NoError(t, err)
	assert.True(t, store.lockedOnGet)
}

func Test_Manager_GetCertificate_releasesLockOnCompletion(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 36),
		NextOcspUpdate: time.Now().Add(time.Hour * 2),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{certificate: cert}

	_, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(
		t.Context(),
		"test",
		"example.com",
		[]string{"example.net"},
	)
	require.NoError(t, err)
	assert.False(t, store.locked)
}

func Test_Manager_GetCertificate_holdsLockWhenSaving(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 2),
		NextOcspUpdate: time.Now().Add(time.Hour * 2),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		Subject:        "example.com",
		AltNames:       []string{"example.net"},
		requiresStaple: &tr,
	}

	store := &fakeStore{}

	_, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{certificate: cert},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetCertificate(t.Context(), "test", "example.com", []string{"example.net"})
	require.NoError(t, err)
	assert.True(t, store.lockedOnSave)
}

func Test_Manager_GetExistingCertificate_retrievesFromStore(t *testing.T) {
	tests := []struct {
		name           string
		notAfter       time.Time
		nextOcspUpdate time.Time
	}{
		{"valid", time.Now().Add(time.Hour * 36), time.Now().Add(time.Hour * 2)},
		{"expiring soon", time.Now().Add(time.Hour * 12), time.Now().Add(time.Hour * 2)},
		{"needs staple soon", time.Now().Add(time.Hour * 36), time.Now().Add(time.Minute * 30)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := &Details{
				NotAfter:       tt.notAfter,
				NextOcspUpdate: tt.nextOcspUpdate,
				Certificate:    certPem,
				PrivateKey:     keyPem,
				OcspResponse:   []byte(ocspResponse),
				requiresStaple: &tr,
			}

			c, err := NewManager(
				&fakeStore{certificate: cert},
				map[string]Supplier{
					"test": &fakeSupplier{},
				},
				[][]string{
					{"test"},
				},
				true,
			).GetExistingCertificate("test", "example.com", []string{"example.net"})
			require.NoError(t, err)
			assert.Equal(
				t,
				cert.Certificate,
				string(certcrypto.PEMEncode(certcrypto.DERCertificateBytes(c.Certificate[0]))),
			)
			assert.Equal(t, cert.PrivateKey, string(certcrypto.PEMEncode(c.PrivateKey)))
			assert.Equal(t, cert.OcspResponse, c.OCSPStaple)
		})
	}
}

func Test_Manager_GetExistingCertificate_returnsNilWhenExpired(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * -12),
		NextOcspUpdate: time.Now().Add(time.Hour * 2),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{certificate: cert}

	c, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetExistingCertificate("test", "example.com", []string{"example.net"})
	require.NoError(t, err)
	assert.Nil(t, c)
}

func Test_Manager_GetExistingCertificate_returnsNilWhenNotStapled(t *testing.T) {
	cert := &Details{
		NotBefore:      time.Now().Add(time.Hour * -36),
		NotAfter:       time.Now().Add(time.Hour * 36),
		NextOcspUpdate: time.Now().Add(time.Hour * -2),
		Certificate:    certPem,
		PrivateKey:     keyPem,
		OcspResponse:   []byte(ocspResponse),
		requiresStaple: &tr,
	}

	store := &fakeStore{certificate: cert}

	c, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetExistingCertificate("test", "example.com", []string{"example.net"})
	require.NoError(t, err)
	assert.Nil(t, c)
}

func Test_Manager_GetExistingCertificate_returnsNilWhenNoCertificateExists(t *testing.T) {
	store := &fakeStore{certificate: nil}

	c, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetExistingCertificate("test", "example.com", []string{"example.net"})
	require.NoError(t, err)
	assert.Nil(t, c)
}

func Test_Manager_GetExistingCertificate_errorsWhenSupplierInvalid(t *testing.T) {
	store := &fakeStore{certificate: nil}

	_, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetExistingCertificate("blah", "example.com", []string{"example.net"})
	require.Error(t, err)
}

func Test_Manager_GetExistingCertificate_errorsWhenStoreErrors(t *testing.T) {
	store := &fakeStore{getErr: errors.New("store unavailable")}

	_, err := NewManager(
		store,
		map[string]Supplier{
			"test": &fakeSupplier{},
		},
		[][]string{
			{"test"},
		},
		true,
	).GetExistingCertificate("test", "example.com", []string{"example.net"})
	require.ErrorIs(t, err, store.getErr)
}
