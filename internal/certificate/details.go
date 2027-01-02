package certificate

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"sort"
	"time"
)

// Details contains the details of a certificate we've previously obtained and saved for future use.
type Details struct {
	Provider string `json:"provider"`
	Issuer   string `json:"issuer"`
	// Directory is the ACME directory the certificate was obtained from. It's blank for self-signed certificates,
	// and those saved before it was recorded.
	Directory string `json:"directory,omitempty"`

	PrivateKey  string `json:"privateKey"`
	Certificate string `json:"certificate"`

	Subject   string    `json:"subject"`
	AltNames  []string  `json:"altNames"`
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`

	OcspResponse   []byte    `json:"ocspResponse"`
	NextOcspUpdate time.Time `json:"nextOcspUpdate"`
	requiresStaple *bool

	AriNextUpdate  time.Time `json:"ariNextUpdate"`
	AriRenewalTime time.Time `json:"ariRenewalTime"`
	AriExplanation string    `json:"ariExplanation"`
}

// ValidFor indicates whether the certificate will be valid for the entirety of the given period.
func (s *Details) ValidFor(period time.Duration) bool {
	return s.NotAfter.After(time.Now().Add(period))
}

// minRenewalMargin is the 12 hours between certificate checks, plus time to obtain a new certificate, so that a
// certificate can't expire between one check and the next.
const minRenewalMargin = 13 * time.Hour

// ShouldRenew indicates whether we should renew the certificate. If the ACME server supports ARI we'll always defer
// to that for renewal state, otherwise certificates are renewed once a third or less of their lifetime remains, or
// minRenewalMargin if that's longer. New certificates are never due for renewal, however short their lifetime.
func (s *Details) ShouldRenew() bool {
	if !s.AriRenewalTime.IsZero() {
		return time.Now().After(s.AriRenewalTime)
	}

	lifetime := s.NotAfter.Sub(s.NotBefore)
	if s.NotBefore.IsZero() {
		// Saved before NotBefore was recorded.
		block, _ := pem.Decode([]byte(s.Certificate))
		if block == nil {
			return true
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return true
		}
		lifetime = cert.NotAfter.Sub(cert.NotBefore)
	}

	return !s.ValidFor(max(lifetime/3, min(minRenewalMargin, lifetime/10*9)))
}

// HasStapleFor indicates whether the OCSP staple covers the entirety of the given period.
func (s *Details) HasStapleFor(period time.Duration) bool {
	return s.NextOcspUpdate.After(time.Now().Add(period))
}

// IsFor determines whether this certificate covers the given subject and altNames (and no more).
func (s *Details) IsFor(subject string, altNames []string) bool {
	if s.Subject != subject || len(s.AltNames) != len(altNames) {
		return false
	}

	// Create copies of the names, so we can in-place sort them without mutating random caller data.
	altNames1 := append([]string(nil), s.AltNames...)
	altNames2 := append([]string(nil), altNames...)
	sort.Strings(altNames1)
	sort.Strings(altNames2)

	return slices.Equal(altNames1, altNames2)
}

// RequiresStaple indicates whether this certificate has the `must-staple` extension enabled.
func (s *Details) RequiresStaple() bool {
	if s.requiresStaple != nil {
		return *s.requiresStaple
	}

	block, _ := pem.Decode([]byte(s.Certificate))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}

	res := false
	for i := range cert.Extensions {
		if cert.Extensions[i].Id.String() == "1.3.6.1.5.5.7.1.24" {
			res = true
		}
	}
	s.requiresStaple = &res
	return res
}

// keyPair returns this certificate's public and private key and OCSP staple as a tls.Certificate.
func (s *Details) keyPair() (*tls.Certificate, error) {
	cert, err := tls.X509KeyPair([]byte(s.Certificate), []byte(s.PrivateKey))
	if err != nil {
		return nil, err
	}
	cert.OCSPStaple = s.OcspResponse
	return &cert, nil
}
