package proxy

import (
	"crypto/tls"
	"slices"
	"sync/atomic"
	"time"
)

// Route describes one way that a request may be mapped from the original HTTP request to an upstream server.
type Route struct {
	Domains           []string
	Upstreams         []Upstream
	Subject           []string
	Headers           []Header
	ErrorMappings     []ErrorMapping
	Providers         []string // Certificate providers to use together, in order of preference
	RedirectToPrimary bool

	certificates atomic.Pointer[[]routeCertificate]
}

func (r *Route) CertificateNames() (string, []string) {
	if len(r.Subject) > 0 {
		return r.Subject[0], r.Subject[1:]
	}
	return r.Domains[0], r.Domains[1:]
}

// ErrorMappingForStatus returns the first error mapping configured for the given status code,
// or nil if there is none.
func (r *Route) ErrorMappingForStatus(status int) *ErrorMapping {
	for i := range r.ErrorMappings {
		if r.ErrorMappings[i].Status == status {
			return &r.ErrorMappings[i]
		}
	}
	return nil
}

// routeCertificate is a route's certificate from one supplier, or nil if it doesn't have one yet.
type routeCertificate struct {
	supplier    string
	certificate *tls.Certificate
}

// certificateForClient returns the first of the route's certificates that the client supports, or the last one if it
// supports none of them. Expired certificates are only used if there's nothing else.
func (r *Route) certificateForClient(hello *tls.ClientHelloInfo) *tls.Certificate {
	var valid, expired []*tls.Certificate
	now := time.Now()
	for _, c := range r.loadCertificates() {
		switch {
		case c.certificate == nil:
		case c.certificate.Leaf != nil && now.After(c.certificate.Leaf.NotAfter):
			expired = append(expired, c.certificate)
		default:
			valid = append(valid, c.certificate)
		}
	}

	candidates := valid
	if len(candidates) == 0 {
		candidates = expired
	}
	if len(candidates) == 0 {
		return nil
	}

	last := len(candidates) - 1
	for _, cert := range candidates[:last] {
		if clientSupports(hello, cert) {
			return cert
		}
	}
	return candidates[last]
}

func clientSupports(hello *tls.ClientHelloInfo, cert *tls.Certificate) bool {
	// The fallback route is used for names that its certificates don't cover, so the name isn't checked.
	unnamed := *hello
	unnamed.ServerName = ""
	return unnamed.SupportsCertificate(cert) == nil
}

func (r *Route) hasCertificate() bool {
	return slices.ContainsFunc(r.loadCertificates(), func(c routeCertificate) bool { return c.certificate != nil })
}

func (r *Route) isMissingCertificate() bool {
	return slices.ContainsFunc(r.loadCertificates(), func(c routeCertificate) bool { return c.certificate == nil })
}

func (r *Route) certificateFrom(supplier string) *tls.Certificate {
	for _, c := range r.loadCertificates() {
		if c.supplier == supplier {
			return c.certificate
		}
	}
	return nil
}

func (r *Route) suppliers() []string {
	certificates := r.loadCertificates()
	res := make([]string, len(certificates))
	for i := range certificates {
		res[i] = certificates[i].supplier
	}
	return res
}

func (r *Route) loadCertificates() []routeCertificate {
	if certificates := r.certificates.Load(); certificates != nil {
		return *certificates
	}
	return nil
}

// setSuppliers sets which suppliers the route has certificates from, in order of preference, keeping any certificates
// it already has from them.
func (r *Route) setSuppliers(suppliers []string) {
	updated := make([]routeCertificate, len(suppliers))
	for i, supplier := range suppliers {
		updated[i] = routeCertificate{supplier: supplier, certificate: r.certificateFrom(supplier)}
	}
	r.certificates.Store(&updated)
}

// setCertificate replaces the certificate from one of the route's suppliers.
func (r *Route) setCertificate(supplier string, cert *tls.Certificate) {
	for {
		current := r.certificates.Load()
		if current == nil {
			return
		}

		updated := slices.Clone(*current)
		for i := range updated {
			if updated[i].supplier == supplier {
				updated[i].certificate = cert
			}
		}
		if r.certificates.CompareAndSwap(current, &updated) {
			return
		}
	}
}

// Upstream represents a configured upstream server for a route.
type Upstream struct {
	Host string
}

// HeaderOp determines how a header should be modified.
type HeaderOp int

const (
	HeaderOpDelete  HeaderOp = iota // Deletes all instances of the header
	HeaderOpAdd                     // Adds a new header, regardless of existing ones
	HeaderOpReplace                 // Removes any existing headers of the same name, and adds a new one
	HeaderOpDefault                 // Sets the header if it doesn't already exist, otherwise leaves it alone
)

// Header represents a header that should be modified in the response from upstream.
type Header struct {
	Name      string
	Value     string
	Operation HeaderOp
}

// ErrorMapping describes an upstream that should be used to generate the response for a request
// that results in a particular error status code, either because the upstream returned it or
// because it could not be contacted at all.
type ErrorMapping struct {
	Status   int    // The error status code that triggers the mapping
	Upstream string // The host (and port) of the upstream to fetch the response from
	Path     string // The path to request from the upstream. If empty, the original request path is used.
	RawQuery string // The query string to use when requesting Path, if any
}
