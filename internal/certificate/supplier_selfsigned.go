package certificate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
)

type SelfSignedSupplier struct {
}

func NewSelfSignedSupplier() *SelfSignedSupplier {
	return &SelfSignedSupplier{}
}

func (s *SelfSignedSupplier) GetCertificate(
	_ context.Context,
	subject string,
	altNames []string,
	shouldStaple bool,
) (*Details, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}

	template := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"Centauri"},
			CommonName:   subject,
		},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(time.Hour * 24 * 30),

		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              append([]string{subject}, altNames...),
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, key.Public(), key)
	if err != nil {
		return nil, err
	}

	return &Details{
		PrivateKey:     string(certcrypto.PEMEncode(key)),
		Certificate:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})),
		Subject:        subject,
		AltNames:       altNames,
		NotBefore:      template.NotBefore,
		NotAfter:       template.NotAfter,
		NextOcspUpdate: time.Now().Add(time.Hour * 24 * 30), // As the cert expires
	}, nil
}

func (s *SelfSignedSupplier) UpdateStaple(_ context.Context, _ *Details) error {
	// Shouldn't be called - self-signed certs aren't stapled
	return nil
}

// UpdateRenewalInfo defers the next check until the certificate expires, as there's no renewal info to fetch.
func (s *SelfSignedSupplier) UpdateRenewalInfo(_ context.Context, cert *Details) error {
	cert.AriNextUpdate = cert.NotAfter
	return nil
}

func (s *SelfSignedSupplier) MinStapleValidity() time.Duration {
	return time.Second
}

func (s *SelfSignedSupplier) Directory() string {
	return ""
}
