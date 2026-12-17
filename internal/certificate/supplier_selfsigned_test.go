package certificate

import (
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_SelfSignedSupplier_GetCertificate_returnsCertWithCorrectNames(t *testing.T) {
	supplier := &SelfSignedSupplier{}
	details, err := supplier.GetCertificate(
		t.Context(),
		"subject.example.com",
		[]string{"alt1.example.com", "alt2.example.com"},
		false,
	)

	require.NoError(t, err)

	cert, err := certcrypto.ParsePEMCertificate([]byte(details.Certificate))

	require.NoError(t, err)

	assert.Equal(t, "subject.example.com", cert.Subject.CommonName)
	assert.Equal(t, []string{"subject.example.com", "alt1.example.com", "alt2.example.com"}, cert.DNSNames)
	assert.WithinDuration(t, cert.NotBefore, details.NotBefore, time.Second)
	assert.WithinDuration(t, cert.NotAfter, details.NotAfter, time.Second)
}

func Test_SelfSignedSupplier_GetCertificate_usesDifferentSerials(t *testing.T) {
	supplier := &SelfSignedSupplier{}

	first, err := supplier.GetCertificate(t.Context(), "example.com", nil, false)
	require.NoError(t, err)
	second, err := supplier.GetCertificate(t.Context(), "example.com", nil, false)
	require.NoError(t, err)

	firstCert, err := certcrypto.ParsePEMCertificate([]byte(first.Certificate))
	require.NoError(t, err)
	secondCert, err := certcrypto.ParsePEMCertificate([]byte(second.Certificate))
	require.NoError(t, err)

	assert.NotEqual(t, firstCert.SerialNumber, secondCert.SerialNumber)
}

func Test_SelfSignedSupplier_UpdateRenewalInfo_defersUntilExpiry(t *testing.T) {
	supplier := &SelfSignedSupplier{}
	details, err := supplier.GetCertificate(t.Context(), "example.com", nil, false)
	require.NoError(t, err)

	require.NoError(t, supplier.UpdateRenewalInfo(t.Context(), details))
	assert.Equal(t, details.NotAfter, details.AriNextUpdate)
}
