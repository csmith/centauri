package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeCertManager struct {
	existingCert *tls.Certificate
	certificate  *tls.Certificate
	existingErr  error
	err          error
	supplier     string
	subject      string
	altNames     []string
}

func fakeSuppliers(preferred []string) []string {
	if len(preferred) == 0 {
		return []string{"default"}
	}
	return preferred
}

func (f *fakeCertManager) Suppliers(preferred []string) []string {
	return fakeSuppliers(preferred)
}

func (f *fakeCertManager) GetCertificate(
	_ context.Context,
	supplier string,
	subject string,
	altNames []string,
) (*tls.Certificate, error) {
	f.supplier = supplier
	f.subject = subject
	f.altNames = altNames
	return f.certificate, f.err
}

func (f *fakeCertManager) GetExistingCertificate(
	supplier string,
	subject string,
	altNames []string,
) (*tls.Certificate, error) {
	f.supplier = supplier
	f.subject = subject
	f.altNames = altNames
	return f.existingCert, f.existingErr
}

var dummyCert = &tls.Certificate{}

func Test_Manager_SetRoutes_doesNotServeRouteIfNoCertificateFound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{
			err: errors.New("ruh roh"),
		}

		route := &Route{
			Domains: []string{"example.com"},
		}

		manager := NewManager(certManager)
		manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()
		assert.Equal(t, "example.com", certManager.subject)
		assert.Equal(t, []string{}, certManager.altNames)
		assert.Nil(t, manager.routeForDomain("example.com"))
	})
}

func Test_Manager_SetRoutes_servesRouteIfOldCertificateFound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{
			err:          errors.New("ruh roh"),
			existingCert: dummyCert,
		}

		route := &Route{
			Domains: []string{"example.com"},
		}

		manager := NewManager(certManager)
		manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()
		assert.Equal(t, "example.com", certManager.subject)
		assert.Equal(t, []string{}, certManager.altNames)
		assert.Equal(t, route, manager.routeForDomain("example.com"))
		assert.Equal(t, dummyCert, route.certificateFrom("default"))
	})
}

func Test_Manager_routeForDomain_returnsNullIfNoRouteFound(t *testing.T) {

	res := NewManager(&fakeCertManager{
		err: errors.New("ruh roh"),
	}).routeForDomain("example.com")
	assert.Nil(t, res)
}

func Test_Manager_routeForDomain_returnsFallbackIfSpecified(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {

		manager := NewManager(&fakeCertManager{
			certificate: dummyCert,
		})
		route := &Route{
			Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
		}
		manager.SetRoutes(t.Context(), []*Route{route}, route)
		synctest.Wait()

		res := manager.routeForDomain("example.net")
		assert.Equal(t, route, res)
	})
}

func Test_Manager_SetRoutes_obtainsCertificateForFallbackNotInRoutes(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			manager := NewManager(
				&fakeCertManager{
					existingErr: errors.New("ruh roh"),
					certificate: dummyCert,
				},
			)
			fallback := &Route{
				Domains: []string{"fallback.example.com"},
			}
			manager.SetRoutes(t.Context(), nil, fallback)
			synctest.Wait()

			assert.Equal(t, fallback, manager.routeForDomain("example.net"))
		},
	)
}

func Test_Manager_SetRoutes_concurrentWithLookupsOfFallback(t *testing.T) {
	manager := NewManager(nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			manager.SetRoutes(t.Context(), nil, &Route{
				Domains: []string{"example.com"},
			})
		}
	}()

	for {
		select {
		case <-done:
			assert.NotNil(t, manager.routeForDomain("example.net"))
			return
		default:
			manager.routeForDomain("example.net")
		}
	}
}

func Test_Manager_routeForDomain_returnsCertificateForDomain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {

		manager := NewManager(&fakeCertManager{
			certificate: dummyCert,
		})
		route := &Route{
			Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
		}
		manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()

		assert.Equal(t, route, manager.routeForDomain("example.com"))
		assert.Equal(t, route, manager.routeForDomain("test.example.com"))
		assert.Equal(t, route, manager.routeForDomain("test.deep.example.com"))
	})
}

func Test_Manager_routeForDomain_matchesCaseInsensitively(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {

		manager := NewManager(&fakeCertManager{
			certificate: dummyCert,
		})
		route := &Route{
			Domains: []string{"ExAmPlE.com"},
		}
		manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()

		assert.Equal(t, route, manager.routeForDomain("example.com"))
		assert.Equal(t, route, manager.routeForDomain("EXAMPLE.COM"))
	})
}

func Test_Manager_CertificateForClient_returnsNullIfNoRouteFound(t *testing.T) {

	res, err := NewManager(&fakeCertManager{
		err: errors.New("ruh roh"),
	}).CertificateForClient(&tls.ClientHelloInfo{ServerName: "example.com"})
	assert.Nil(t, res)
	assert.NoError(t, err)
}

func Test_Manager_CertificateForClient_returnsCertificateForDomain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {

		manager := NewManager(&fakeCertManager{
			certificate: dummyCert,
		})
		route := &Route{
			Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
		}
		manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()
		manager.CheckCertificates(t.Context())

		res, err := manager.CertificateForClient(&tls.ClientHelloInfo{ServerName: "example.com"})
		assert.Equal(t, dummyCert, res)
		require.NoError(t, err)

		res, err = manager.CertificateForClient(&tls.ClientHelloInfo{ServerName: "test.example.com"})
		assert.Equal(t, dummyCert, res)
		require.NoError(t, err)

		res, err = manager.CertificateForClient(&tls.ClientHelloInfo{ServerName: "test.deep.example.com"})
		assert.Equal(t, dummyCert, res)
		assert.NoError(t, err)
	})
}

func Test_Manager_CertificateForClient_returnsCertificateForFallbackDomainIfSpecified(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {

		manager := NewManager(&fakeCertManager{
			certificate: dummyCert,
		})
		route := &Route{
			Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
		}
		manager.SetRoutes(t.Context(), []*Route{route}, route)
		synctest.Wait()
		manager.CheckCertificates(t.Context())

		res, err := manager.CertificateForClient(&tls.ClientHelloInfo{ServerName: "example.net"})
		assert.Equal(t, dummyCert, res)
		assert.NoError(t, err)
	})
}

func Test_Manager_CertificateForClient_returnsErrorIfNoProviderConfigured(t *testing.T) {
	manager := NewManager(nil)
	route := &Route{
		Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
	}
	manager.SetRoutes(t.Context(), []*Route{route}, nil)

	_, err := manager.CertificateForClient(&tls.ClientHelloInfo{ServerName: "example.com"})
	assert.Error(t, err)
}

func Test_Manager_SetRoutes_setsCertificateOnRoutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {

		manager := NewManager(&fakeCertManager{
			certificate: dummyCert,
		})
		manager.SetRoutes(
			t.Context(),
			[]*Route{{
				Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
			}},
			nil,
		)
		synctest.Wait()
		manager.CheckCertificates(t.Context())

		assert.Equal(t, dummyCert, manager.routeForDomain("example.com").certificateFrom("default"))
		assert.Equal(t, dummyCert, manager.routeForDomain("test.example.com").certificateFrom("default"))
		assert.Equal(t, dummyCert, manager.routeForDomain("test.deep.example.com").certificateFrom("default"))
	})
}

func Test_Manager_SetRoutes_ignoresCertificateIfProviderNotConfigured(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := NewManager(nil)
		manager.SetRoutes(
			t.Context(),
			[]*Route{{
				Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
			}},
			nil,
		)
		synctest.Wait()

		assert.Nil(t, manager.routeForDomain("example.com").certificateFrom("default"))
		assert.Nil(t, manager.routeForDomain("test.example.com").certificateFrom("default"))
		assert.Nil(t, manager.routeForDomain("test.deep.example.com").certificateFrom("default"))
	})
}

func Test_Manager_SetRoutes_removesPreviousRoutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {

		manager := NewManager(&fakeCertManager{
			certificate: dummyCert,
		})
		manager.SetRoutes(
			t.Context(),
			[]*Route{{
				Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
			}},
			nil,
		)
		synctest.Wait()
		manager.SetRoutes(t.Context(), []*Route{}, nil)
		synctest.Wait()

		assert.Nil(t, manager.routeForDomain("example.com"))
		assert.Nil(t, manager.routeForDomain("test.example.com"))
		assert.Nil(t, manager.routeForDomain("test.deep.example.com"))
	})
}

func Test_Manager_CheckCertificates_doesNotServeUncertifiedRouteIfGetCertificateFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{
			certificate: dummyCert,
		}

		route := &Route{
			Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
		}

		manager := NewManager(certManager)
		manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()

		certManager.err = errors.New("ruh roh")
		manager.CheckCertificates(t.Context())
		assert.Nil(t, manager.routeForDomain("example.com"))
	})
}

func Test_Manager_SetRoutes_keepsCurrentCertificateForSameNamesIfLookupFails(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			certManager := &fakeCertManager{
				certificate: dummyCert,
			}

			manager := NewManager(certManager)
			manager.SetRoutes(
				t.Context(),
				[]*Route{
					{
						Domains: []string{"example.com", "www.example.com"},
					},
				},
				nil,
			)
			synctest.Wait()

			certManager.err = errors.New("ruh roh")
			certManager.existingErr = errors.New("store unavailable")
			sameNames := &Route{
				Domains: []string{"example.com", "www.example.com"},
			}
			otherNames := &Route{
				Domains: []string{"example.net"},
			}
			otherProvider := &Route{
				Domains:   []string{"example.com", "www.example.com"},
				Providers: []string{"other"},
			}
			manager.SetRoutes(t.Context(), []*Route{sameNames, otherNames, otherProvider}, nil)
			synctest.Wait()

			assert.Same(t, dummyCert, sameNames.certificateFrom("default"))
			assert.Nil(t, otherNames.certificateFrom("default"))
			assert.Nil(t, otherProvider.certificateFrom("other"))
		},
	)
}

func Test_Manager_CheckCertificates_keepsCurrentCertificateIfLookupFails(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			certManager := &fakeCertManager{
				certificate: dummyCert,
			}

			route := &Route{
				Domains: []string{"example.com"},
			}

			manager := NewManager(certManager)
			manager.SetRoutes(t.Context(), []*Route{route}, nil)
			synctest.Wait()

			certManager.err = errors.New("ruh roh")
			certManager.existingErr = errors.New("store unavailable")
			manager.CheckCertificates(t.Context())
			assert.Same(t, dummyCert, route.certificateFrom("default"))
		},
	)
}

func Test_Manager_CheckCertificates_servesRouteIfGetCertificateFails_andPreviousCertificateExists(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{
			certificate:  dummyCert,
			existingCert: dummyCert,
		}

		route := &Route{
			Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
		}

		manager := NewManager(certManager)
		manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()

		certManager.err = errors.New("ruh roh")
		manager.CheckCertificates(t.Context())
		assert.Equal(t, route, manager.routeForDomain("example.com"))
	})
}

func Test_Manager_CheckCertificates_passesSupplierSpecifiedByRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{}

		NewManager(certManager).SetRoutes(
			t.Context(),
			[]*Route{{
				Domains:   []string{"test.deep.example.com", "test.example.com", "example.com"},
				Providers: []string{"f2"},
			}},
			nil,
		)
		synctest.Wait()

		assert.Equal(t, "f2", certManager.supplier)
		assert.Equal(t, "test.deep.example.com", certManager.subject)
	})
}

func Test_Manager_SetRoutes_usesSubjectWhenSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{}

		NewManager(certManager).SetRoutes(
			t.Context(),
			[]*Route{{
				Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
				Subject: []string{"example.com", "*.example.com"},
			}},
			nil,
		)
		synctest.Wait()

		assert.Equal(t, "example.com", certManager.subject)
		assert.Equal(t, []string{"*.example.com"}, certManager.altNames)
	})
}

func Test_Manager_SetRoutes_fallsBackToDomainsWhenSubjectNotSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{}

		NewManager(certManager).SetRoutes(
			t.Context(),
			[]*Route{{
				Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
			}},
			nil,
		)
		synctest.Wait()

		assert.Equal(t, "test.deep.example.com", certManager.subject)
		assert.Equal(t, []string{"test.example.com", "example.com"}, certManager.altNames)
	})
}

func Test_Manager_CheckCertificates_updatesAllCertificates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{
			certificate: dummyCert,
		}

		manager := NewManager(certManager)
		manager.SetRoutes(
			t.Context(),
			[]*Route{
				{
					Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
				},
				{
					Domains: []string{"test.example.net"},
				},
			},
			nil,
		)
		synctest.Wait()

		newCert := &tls.Certificate{OCSPStaple: []byte("Different!")}
		certManager.certificate = newCert
		manager.CheckCertificates(t.Context())

		assert.Equal(t, newCert, manager.routeForDomain("example.com").certificateFrom("default"))
		assert.Equal(t, newCert, manager.routeForDomain("test.example.com").certificateFrom("default"))
		assert.Equal(t, newCert, manager.routeForDomain("test.deep.example.com").certificateFrom("default"))
		assert.Equal(t, newCert, manager.routeForDomain("test.example.net").certificateFrom("default"))
	})
}

func Test_Manager_CheckCertificates_servesRoutesIfNoProvider(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := NewManager(nil)
		manager.SetRoutes(
			t.Context(),
			[]*Route{
				{
					Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
				},
				{
					Domains: []string{"test.example.net"},
				},
			},
			nil,
		)
		synctest.Wait()

		manager.CheckCertificates(t.Context())
		assert.NotNil(t, manager.routeForDomain("example.com"))
		assert.NotNil(t, manager.routeForDomain("test.example.net"))
	})
}

func Test_Manager_MonitorCertificates_checksPeriodicallyUntilCancelled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{certificate: dummyCert}
		route := &Route{
			Domains: []string{"example.com"},
		}

		manager := NewManager(certManager)
		manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()
		certManager.subject = "" // discard the calls made while the routes were installed

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			manager.MonitorCertificates(ctx, time.Millisecond)
		}()

		time.Sleep(10 * time.Millisecond)
		cancel()
		select {
		case <-done:
		case <-time.After(time.Minute):
			t.Fatal("MonitorCertificates did not return after cancellation")
		}

		assert.Equal(t, "example.com", certManager.subject)
	})
}

// recordingCertManager records the subject of each GetCertificate call. Subjects in block wait
// for their channel to be closed, and subjects and suppliers in fail return an error.
type recordingCertManager struct {
	block map[string]chan struct{}

	mutex sync.Mutex
	fail  map[string]bool
	calls []string
}

func (r *recordingCertManager) Suppliers(preferred []string) []string {
	return fakeSuppliers(preferred)
}

func (r *recordingCertManager) GetCertificate(
	_ context.Context,
	supplier string,
	subject string,
	_ []string,
) (*tls.Certificate, error) {
	r.mutex.Lock()
	r.calls = append(r.calls, subject)
	r.mutex.Unlock()

	if ch, ok := r.block[subject]; ok {
		<-ch
	}

	r.mutex.Lock()
	defer r.mutex.Unlock()
	if r.fail[subject] || r.fail[supplier] {
		return nil, errors.New("validation failed")
	}
	return dummyCert, nil
}

func (r *recordingCertManager) GetExistingCertificate(string, string, []string) (*tls.Certificate, error) {
	return nil, nil
}

func (r *recordingCertManager) SetFailing(subject string, failing bool) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.fail[subject] = failing
}

func (r *recordingCertManager) Calls() []string {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return slices.Clone(r.calls)
}

func Test_Manager_CheckCertificates_skipsRoutesRemovedDuringCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		certManager := &recordingCertManager{
			block: map[string]chan struct{}{"a.com": release},
		}
		manager := NewManager(certManager)

		manager.SetRoutes(
			t.Context(),
			[]*Route{
				{
					Domains: []string{"a.com"},
				},
				{
					Domains: []string{"removed.com"},
				},
			},
			nil,
		)
		synctest.Wait()

		manager.SetRoutes(
			t.Context(),
			[]*Route{
				{
					Domains: []string{"a.com"},
				},
				{
					Domains: []string{"new.com"},
				},
			},
			nil,
		)
		synctest.Wait()
		close(release)
		synctest.Wait()

		assert.Equal(t, []string{"a.com", "a.com", "new.com"}, certManager.Calls())
		assert.NotNil(t, manager.routeForDomain("a.com"))
		assert.NotNil(t, manager.routeForDomain("new.com"))
	})
}

func Test_Manager_CheckCertificates_coalescesReloadsDuringCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		certManager := &recordingCertManager{
			block: map[string]chan struct{}{"a.com": release},
			fail:  map[string]bool{"bad.com": true},
		}
		manager := NewManager(certManager)
		routes := func() []*Route {
			return []*Route{
				{
					Domains: []string{"bad.com"},
				},
				{
					Domains: []string{"a.com"},
				},
			}
		}

		manager.SetRoutes(t.Context(), routes(), nil)
		synctest.Wait()
		for range 5 {
			manager.SetRoutes(t.Context(), routes(), nil)
		}
		synctest.Wait()
		close(release)
		synctest.Wait()

		assert.Equal(t, []string{"bad.com", "a.com", "a.com"}, certManager.Calls())
		assert.Nil(t, manager.routeForDomain("bad.com"))

		manager.CheckCertificates(t.Context())
		assert.Equal(t, []string{"bad.com", "a.com", "a.com", "bad.com", "a.com"}, certManager.Calls())
	})
}

func Test_Manager_CheckCertificates_retriesUncertifiedRoutesWithBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &recordingCertManager{
			fail: map[string]bool{"new.com": true},
		}
		manager := NewManager(certManager)

		manager.SetRoutes(
			t.Context(),
			[]*Route{
				{
					Domains: []string{"new.com"},
				},
			},
			nil,
		)
		synctest.Wait()
		assert.Len(t, certManager.Calls(), 1)

		for i, delay := range []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute} {
			time.Sleep(delay - time.Second)
			synctest.Wait()
			assert.Len(t, certManager.Calls(), i+1, "retried before %s", delay)

			time.Sleep(time.Second)
			synctest.Wait()
			assert.Len(t, certManager.Calls(), i+2, "not retried after %s", delay)
		}
		assert.Nil(t, manager.routeForDomain("new.com"))

		certManager.SetFailing("new.com", false)
		time.Sleep(80 * time.Minute)
		synctest.Wait()
		assert.NotNil(t, manager.routeForDomain("new.com"))

		calls := len(certManager.Calls())
		time.Sleep(11 * time.Hour)
		synctest.Wait()
		assert.Len(t, certManager.Calls(), calls, "retried after every route had a certificate")
	})
}

func Test_Manager_CheckCertificates_capsRetryDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &recordingCertManager{
			fail: map[string]bool{"new.com": true},
		}
		NewManager(certManager).SetRoutes(
			t.Context(),
			[]*Route{
				{
					Domains: []string{"new.com"},
				},
			},
			nil,
		)
		synctest.Wait()

		// 10m, 20m, 40m, 80m, 160m, 320m, then 6h after each attempt.
		time.Sleep(630 * time.Minute)
		synctest.Wait()
		calls := len(certManager.Calls())

		time.Sleep(6 * time.Hour)
		synctest.Wait()
		assert.Len(t, certManager.Calls(), calls+1)
	})
}

// supplierCertManager has a fixed certificate for each supplier, or none for suppliers that are failing.
type supplierCertManager map[string]*tls.Certificate

func (s supplierCertManager) Suppliers(preferred []string) []string {
	return preferred
}

func (s supplierCertManager) GetCertificate(
	_ context.Context,
	supplier string,
	_ string,
	_ []string,
) (*tls.Certificate, error) {
	if cert := s[supplier]; cert != nil {
		return cert, nil
	}
	return nil, errors.New("supplier unavailable")
}

func (s supplierCertManager) GetExistingCertificate(supplier string, _ string, _ []string) (*tls.Certificate, error) {
	return s[supplier], nil
}

func Test_Manager_CertificateForClient_picksFromSeveralCertificates(t *testing.T) {
	newCert := func(keyType certcrypto.KeyType, notAfter time.Time) *tls.Certificate {
		key, err := certcrypto.GeneratePrivateKey(keyType)
		require.NoError(t, err)
		return &tls.Certificate{
			PrivateKey: key,
			Leaf:       &x509.Certificate{NotAfter: notAfter},
		}
	}
	future, past := time.Now().Add(time.Hour), time.Unix(0, 0)
	pq, ec, rsa := newCert(
		certcrypto.MLDSA44,
		future,
	), newCert(certcrypto.EC256, future), newCert(certcrypto.RSA2048, future)
	expiredPq, expiredEc := newCert(certcrypto.MLDSA44, past), newCert(certcrypto.EC256, past)

	hello := func(version uint16, schemes ...tls.SignatureScheme) *tls.ClientHelloInfo {
		return &tls.ClientHelloInfo{
			// Certificates for the fallback route won't match the name.
			ServerName: "unknown.example.net",
			SupportedVersions: []uint16{
				version,
			},
			SignatureSchemes: schemes,
			SupportedCurves:  []tls.CurveID{tls.X25519, tls.CurveP256},
			SupportedPoints:  []uint8{0},
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			},
		}
	}
	all := []tls.SignatureScheme{tls.PSSWithSHA256, tls.ECDSAWithP256AndSHA256, tls.MLDSA44}

	tests := []struct {
		name  string
		certs supplierCertManager
		hello *tls.ClientHelloInfo
		want  *tls.Certificate
	}{
		{
			"first if everything is supported",
			supplierCertManager{"pq": pq, "ec": ec, "rsa": rsa},
			hello(tls.VersionTLS13, all...),
			pq,
		},
		{
			"first with a supported signature algorithm",
			supplierCertManager{"pq": pq, "ec": ec, "rsa": rsa},
			hello(tls.VersionTLS13, tls.PSSWithSHA256, tls.ECDSAWithP256AndSHA256),
			ec,
		},
		{
			"first supported by the TLS version",
			supplierCertManager{"pq": pq, "ec": ec, "rsa": rsa},
			hello(tls.VersionTLS12, all...),
			ec,
		},
		{
			"last if nothing is supported",
			supplierCertManager{"pq": pq, "ec": ec, "rsa": rsa},
			hello(tls.VersionTLS13, tls.Ed25519),
			rsa,
		},
		{
			"last available if nothing is supported",
			supplierCertManager{"pq": pq, "ec": ec},
			hello(tls.VersionTLS13, tls.Ed25519),
			ec,
		},
		{
			"missing certificates are skipped",
			supplierCertManager{"ec": ec, "rsa": rsa},
			hello(tls.VersionTLS13, all...),
			ec,
		},
		{
			"expired certificates are skipped",
			supplierCertManager{"pq": expiredPq, "ec": ec, "rsa": rsa},
			hello(tls.VersionTLS13, all...),
			ec,
		},
		{
			"expired fallback is skipped",
			supplierCertManager{"pq": pq, "ec": expiredEc},
			hello(tls.VersionTLS13, tls.ECDSAWithP256AndSHA256),
			pq,
		},
		{
			"expired certificate if there's nothing else",
			supplierCertManager{"pq": expiredPq, "ec": expiredEc},
			hello(tls.VersionTLS13, tls.ECDSAWithP256AndSHA256),
			expiredEc,
		},
		{
			"none",
			supplierCertManager{},
			hello(tls.VersionTLS13, all...),
			nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				route := &Route{
					Domains:   []string{"example.com"},
					Providers: []string{"pq", "ec", "rsa"},
				}
				manager := NewManager(tt.certs)
				manager.SetRoutes(ctx, []*Route{route}, route)
				synctest.Wait()

				cert, err := manager.CertificateForClient(tt.hello)
				require.NoError(t, err)
				assert.Same(t, tt.want, cert)
				assert.Equal(t, tt.want != nil, manager.routeForDomain("example.com") != nil)
			})
		})
	}
}

func Test_Manager_CheckCertificates_retriesMissingCertificateOfServedRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &recordingCertManager{
			fail: map[string]bool{"bad": true},
		}
		route := &Route{
			Domains:   []string{"example.com"},
			Providers: []string{"bad", "good"},
		}
		manager := NewManager(certManager)
		manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()
		assert.NotNil(t, manager.routeForDomain("example.com"))
		assert.Nil(t, route.certificateFrom("bad"))

		certManager.SetFailing("bad", false)
		time.Sleep(certificateRetryMinDelay)
		synctest.Wait()
		assert.NotNil(t, route.certificateFrom("bad"))
		assert.NotNil(t, route.certificateFrom("good"))
	})
}
