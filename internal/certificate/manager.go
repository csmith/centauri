package certificate

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"time"
)

// Store provides functions to get and store certificates. GetCertificate returns a nil certificate and no error if
// no matching certificate is stored.
type Store interface {
	GetCertificate(provider string, subject string, altNames []string) (*Details, error)
	SaveCertificate(cert *Details) error
	LockCertificate(subjectName string, altNames []string)
	UnlockCertificate(subjectName string, altNames []string)
}

// Supplier provides new certificates and OCSP staples.
type Supplier interface {
	GetCertificate(ctx context.Context, subject string, altNames []string, shouldStaple bool) (*Details, error)
	UpdateStaple(ctx context.Context, cert *Details) error
	UpdateRenewalInfo(ctx context.Context, cert *Details) error
	MinStapleValidity() time.Duration
	// Directory is the ACME directory that certificates are obtained from, or blank if there isn't one.
	Directory() string
}

// Manager is responsible for co-ordinating a certificate store and supplier, providing a means to obtain a valid
// certificate with an OCSP staple.
type Manager struct {
	shouldStaple       bool
	store              Store
	suppliers          map[string]Supplier
	supplierPreference []string
}

// NewManager returns a new certificate manager backed by the given store and supplier.
func NewManager(store Store, suppliers map[string]Supplier, supplierPreference []string, shouldStaple bool) *Manager {
	return &Manager{
		shouldStaple:       shouldStaple,
		store:              store,
		suppliers:          suppliers,
		supplierPreference: supplierPreference,
	}
}

// GetCertificate returns a certificate for the given subject and alternate names. This may take some time if a new
// certificate needs to be obtained, or the OCSP staple needs to be updated.
func (m *Manager) GetCertificate(
	ctx context.Context,
	preferredSupplier string,
	subject string,
	altNames []string,
) (*tls.Certificate, error) {
	supplier, supplierName, err := m.supplier(preferredSupplier)
	if err != nil {
		return nil, err
	}

	m.store.LockCertificate(subject, altNames)
	defer m.store.UnlockCertificate(subject, altNames)

	cert, err := m.store.GetCertificate(supplierName, subject, altNames)
	if err != nil {
		return nil, fmt.Errorf("failed to load stored certificate for %s: %w", subject, err)
	}

	if cert == nil {
		slog.Info("Obtaining new certificate", "provider", supplierName, "domain", subject, "altNames", altNames)
		return m.obtain(ctx, supplier, supplierName, subject, altNames)
	}

	if cert.Directory == "" && supplier.Directory() != "" {
		m.recordDirectory(supplier, cert)
	}

	if cert.Directory != supplier.Directory() {
		slog.Info(
			"Replacing certificate from a different ACME directory",
			"provider", supplierName,
			"domain", subject,
			"altNames", altNames,
			"previous", cert.Directory,
			"configured", supplier.Directory(),
		)
		return m.obtain(ctx, supplier, supplierName, subject, altNames)
	}

	if cert.AriNextUpdate.Before(time.Now()) {
		m.updateRenewalInfo(ctx, supplier, cert, true)
	}

	if cert.ShouldRenew() {
		slog.Info("Renewing certificate", "provider", supplierName, "domain", subject, "altNames", altNames)
		return m.obtain(ctx, supplier, supplierName, subject, altNames)
	}

	if cert.RequiresStaple() && !cert.HasStapleFor(supplier.MinStapleValidity()) {
		slog.Info("Obtaining new OCSP staple", "domain", subject, "altNames", altNames)
		return m.staple(ctx, supplier, cert)
	}

	return cert.keyPair()
}

// GetExistingCertificate returns a previously saved certificate with the given subject and alternate names if it is
// still valid. Certificates should be renewed by calling GetCertificate, which will block and return the new
// certificate.
//
// If there is no stored certificate, or it is no longer valid, then a nil certificate and no error is returned.
// An error means the certificate couldn't be looked up or loaded (e.g. because the store is unavailable).
func (m *Manager) GetExistingCertificate(
	preferredSupplier string,
	subject string,
	altNames []string,
) (*tls.Certificate, error) {
	_, supplierName, err := m.supplier(preferredSupplier)
	if err != nil {
		return nil, err
	}

	cert, err := m.store.GetCertificate(supplierName, subject, altNames)
	if err != nil {
		return nil, fmt.Errorf("failed to load stored certificate for %s: %w", subject, err)
	}

	if cert == nil || !cert.ValidFor(0) || (cert.RequiresStaple() && !cert.HasStapleFor(0)) {
		return nil, nil
	}

	return cert.keyPair()
}

func (m *Manager) supplier(preferred string) (Supplier, string, error) {
	if preferred != "" {
		s, ok := m.suppliers[preferred]
		if !ok {
			return nil, "", fmt.Errorf("requested supplier not found: %v", preferred)
		}
		return s, preferred, nil
	}

	for i := range m.supplierPreference {
		if s, ok := m.suppliers[m.supplierPreference[i]]; ok {
			return s, m.supplierPreference[i], nil
		}
	}

	return nil, "", fmt.Errorf("no suppliers found for preference: %v", m.supplierPreference)
}

// obtain gets a new certificate and saves it to the store.
func (m *Manager) obtain(
	ctx context.Context,
	supplier Supplier,
	supplierName string,
	subject string,
	altNames []string,
) (*tls.Certificate, error) {
	cert, err := supplier.GetCertificate(ctx, subject, altNames, m.shouldStaple)
	if err != nil {
		return nil, fmt.Errorf("failed to obtain certificate for %s: %w", subject, err)
	}

	cert.Provider = supplierName
	cert.Directory = supplier.Directory()

	m.updateRenewalInfo(ctx, supplier, cert, false)

	if err := m.store.SaveCertificate(cert); err != nil {
		return nil, fmt.Errorf("failed to save certificate for %s: %w", subject, err)
	}

	return cert.keyPair()
}

// recordDirectory assumes that a certificate with no recorded directory came from the supplier's current one.
func (m *Manager) recordDirectory(supplier Supplier, cert *Details) {
	cert.Directory = supplier.Directory()
	if err := m.store.SaveCertificate(cert); err != nil {
		slog.Error("Failed to save certificate's ACME directory", "error", err, "domain", cert.Subject)
	}
}

// staple updates the OCSP staple for the cert and saves it in the store.
func (m *Manager) staple(ctx context.Context, supplier Supplier, cert *Details) (*tls.Certificate, error) {
	if err := supplier.UpdateStaple(ctx, cert); err != nil {
		return nil, fmt.Errorf("failed to obtain OCSP staple for %s: %w", cert.Subject, err)
	}

	if err := m.store.SaveCertificate(cert); err != nil {
		return nil, fmt.Errorf("failed to save certificate for %s: %w", cert.Subject, err)
	}

	return cert.keyPair()
}

// updateRenewalInfo fetches fresh ARI data and optionally saves it to the store.
func (m *Manager) updateRenewalInfo(ctx context.Context, supplier Supplier, cert *Details, save bool) {
	slog.Info("Updating ARI for certificate", "domain", cert.Subject, "altNames", cert.AltNames)
	if err := supplier.UpdateRenewalInfo(ctx, cert); err != nil {
		slog.Error("Failed to update renewal info", "error", err, "domain", cert.Subject, "altNames", cert.AltNames)
		return
	}

	if save {
		if err := m.store.SaveCertificate(cert); err != nil {
			slog.Error(
				"Failed to save certificate after ARI update",
				"error", err,
				"domain", cert.Subject,
				"altNames", cert.AltNames,
			)
		}
	}
}
