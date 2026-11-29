package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeCertManager struct {
	existingCert      *tls.Certificate
	certificate       *tls.Certificate
	existingErr       error
	err               error
	preferredSupplier string
	subject           string
	altNames          []string
}

func (f *fakeCertManager) GetCertificate(
	_ context.Context,
	preferredSupplier string,
	subject string,
	altNames []string,
) (*tls.Certificate, error) {
	f.preferredSupplier = preferredSupplier
	f.subject = subject
	f.altNames = altNames
	return f.certificate, f.err
}

func (f *fakeCertManager) GetExistingCertificate(
	preferredSupplier string,
	subject string,
	altNames []string,
) (*tls.Certificate, error) {
	f.preferredSupplier = preferredSupplier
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
		err := manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()
		require.NoError(t, err)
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
		err := manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()
		require.NoError(t, err)
		assert.Equal(t, "example.com", certManager.subject)
		assert.Equal(t, []string{}, certManager.altNames)
		assert.Equal(t, route, manager.routeForDomain("example.com"))
		assert.Equal(t, dummyCert, route.Certificate())
	})
}

func Test_Manager_SetRoutes_returnsErrorIfDomainIsInvalid(t *testing.T) {
	manager := NewManager(nil)
	err := manager.SetRoutes(
		t.Context(),
		[]*Route{{
			Domains: []string{"example..com"},
		}},
		nil,
	)
	assert.Error(t, err)
}

func Test_Manager_routeForDomain_returnsNullIfNoRouteFound(t *testing.T) {
	certManager := &fakeCertManager{
		err: errors.New("ruh roh"),
	}

	manager := NewManager(certManager)
	res := manager.routeForDomain("example.com")
	assert.Nil(t, res)
}

func Test_Manager_routeForDomain_returnsFallbackIfSpecified(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{
			certificate: dummyCert,
		}

		manager := NewManager(certManager)
		route := &Route{
			Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
		}
		_ = manager.SetRoutes(t.Context(), []*Route{route}, route)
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
			_ = manager.SetRoutes(t.Context(), nil, fallback)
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
			_ = manager.SetRoutes(t.Context(), nil, &Route{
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
		certManager := &fakeCertManager{
			certificate: dummyCert,
		}

		manager := NewManager(certManager)
		route := &Route{
			Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
		}
		_ = manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()

		assert.Equal(t, route, manager.routeForDomain("example.com"))
		assert.Equal(t, route, manager.routeForDomain("test.example.com"))
		assert.Equal(t, route, manager.routeForDomain("test.deep.example.com"))
	})
}

func Test_Manager_routeForDomain_matchesCaseInsensitively(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{
			certificate: dummyCert,
		}

		manager := NewManager(certManager)
		route := &Route{
			Domains: []string{"ExAmPlE.com"},
		}
		_ = manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()

		assert.Equal(t, route, manager.routeForDomain("example.com"))
		assert.Equal(t, route, manager.routeForDomain("EXAMPLE.COM"))
	})
}

func Test_Manager_CertificateForClient_returnsNullIfNoRouteFound(t *testing.T) {
	certManager := &fakeCertManager{
		err: errors.New("ruh roh"),
	}

	manager := NewManager(certManager)
	res, err := manager.CertificateForClient(&tls.ClientHelloInfo{ServerName: "example.com"})
	assert.Nil(t, res)
	assert.NoError(t, err)
}

func Test_Manager_CertificateForClient_returnsCertificateForDomain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{
			certificate: dummyCert,
		}

		manager := NewManager(certManager)
		route := &Route{
			Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
		}
		_ = manager.SetRoutes(t.Context(), []*Route{route}, nil)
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
		certManager := &fakeCertManager{
			certificate: dummyCert,
		}

		manager := NewManager(certManager)
		route := &Route{
			Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
		}
		_ = manager.SetRoutes(t.Context(), []*Route{route}, route)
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
	_ = manager.SetRoutes(t.Context(), []*Route{route}, nil)

	_, err := manager.CertificateForClient(&tls.ClientHelloInfo{ServerName: "example.com"})
	assert.Error(t, err)
}

func Test_Manager_SetRoutes_setsCertificateOnRoutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{
			certificate: dummyCert,
		}

		manager := NewManager(certManager)
		_ = manager.SetRoutes(
			t.Context(),
			[]*Route{{
				Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
			}},
			nil,
		)
		synctest.Wait()
		manager.CheckCertificates(t.Context())

		assert.Equal(t, dummyCert, manager.routeForDomain("example.com").Certificate())
		assert.Equal(t, dummyCert, manager.routeForDomain("test.example.com").Certificate())
		assert.Equal(t, dummyCert, manager.routeForDomain("test.deep.example.com").Certificate())
	})
}

func Test_Manager_SetRoutes_ignoresCertificateIfProviderNotConfigured(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := NewManager(nil)
		_ = manager.SetRoutes(
			t.Context(),
			[]*Route{{
				Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
			}},
			nil,
		)
		synctest.Wait()

		assert.Nil(t, manager.routeForDomain("example.com").Certificate())
		assert.Nil(t, manager.routeForDomain("test.example.com").Certificate())
		assert.Nil(t, manager.routeForDomain("test.deep.example.com").Certificate())
	})
}

func Test_Manager_SetRoutes_removesPreviousRoutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{
			certificate: dummyCert,
		}

		manager := NewManager(certManager)
		_ = manager.SetRoutes(
			t.Context(),
			[]*Route{{
				Domains: []string{"test.deep.example.com", "test.example.com", "example.com"},
			}},
			nil,
		)
		synctest.Wait()
		_ = manager.SetRoutes(t.Context(), []*Route{}, nil)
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
		_ = manager.SetRoutes(t.Context(), []*Route{route}, nil)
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
			_ = manager.SetRoutes(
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
				Domains:  []string{"example.com", "www.example.com"},
				Provider: "other",
			}
			_ = manager.SetRoutes(t.Context(), []*Route{sameNames, otherNames, otherProvider}, nil)
			synctest.Wait()

			assert.Same(t, dummyCert, sameNames.Certificate())
			assert.Nil(t, otherNames.Certificate())
			assert.Nil(t, otherProvider.Certificate())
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
			_ = manager.SetRoutes(t.Context(), []*Route{route}, nil)
			synctest.Wait()

			certManager.err = errors.New("ruh roh")
			certManager.existingErr = errors.New("store unavailable")
			manager.CheckCertificates(t.Context())
			assert.Same(t, dummyCert, route.Certificate())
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
		_ = manager.SetRoutes(t.Context(), []*Route{route}, nil)
		synctest.Wait()

		certManager.err = errors.New("ruh roh")
		manager.CheckCertificates(t.Context())
		assert.Equal(t, route, manager.routeForDomain("example.com"))
	})
}

func Test_Manager_CheckCertificates_passesSupplierSpecifiedByRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{}

		manager := NewManager(certManager)
		_ = manager.SetRoutes(
			t.Context(),
			[]*Route{{
				Domains:  []string{"test.deep.example.com", "test.example.com", "example.com"},
				Provider: "f2",
			}},
			nil,
		)
		synctest.Wait()

		assert.Equal(t, "f2", certManager.preferredSupplier)
		assert.Equal(t, "test.deep.example.com", certManager.subject)
	})
}

func Test_Manager_SetRoutes_usesSubjectWhenSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certManager := &fakeCertManager{}

		manager := NewManager(certManager)
		_ = manager.SetRoutes(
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

		manager := NewManager(certManager)
		_ = manager.SetRoutes(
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
		_ = manager.SetRoutes(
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

		assert.Equal(t, newCert, manager.routeForDomain("example.com").Certificate())
		assert.Equal(t, newCert, manager.routeForDomain("test.example.com").Certificate())
		assert.Equal(t, newCert, manager.routeForDomain("test.deep.example.com").Certificate())
		assert.Equal(t, newCert, manager.routeForDomain("test.example.net").Certificate())
	})
}

func Test_Manager_CheckCertificates_servesRoutesIfNoProvider(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := NewManager(nil)
		_ = manager.SetRoutes(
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
		require.NoError(t, manager.SetRoutes(t.Context(), []*Route{route}, nil))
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
// for their channel to be closed, and subjects in fail return an error.
type recordingCertManager struct {
	block map[string]chan struct{}

	mutex sync.Mutex
	fail  map[string]bool
	calls []string
}

func (r *recordingCertManager) GetCertificate(
	_ context.Context,
	_ string,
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
	if r.fail[subject] {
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

		_ = manager.SetRoutes(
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

		_ = manager.SetRoutes(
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

		_ = manager.SetRoutes(t.Context(), routes(), nil)
		synctest.Wait()
		for range 5 {
			_ = manager.SetRoutes(t.Context(), routes(), nil)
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

		_ = manager.SetRoutes(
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
		_ = NewManager(certManager).SetRoutes(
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
