package certificate

import (
	_ "embed"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// expiryTests are shared by the tests of methods that check whether a time is far enough in the future.
var expiryTests = []struct {
	name   string
	expiry time.Time
	period time.Duration
	want   bool
}{
	{
		"Valid for long period",
		time.Now().Add(time.Hour * 24 * 365 * 10),
		time.Hour,
		true,
	},
	{
		"Valid for short period",
		time.Now().Add(time.Hour + time.Minute),
		time.Hour,
		true,
	},
	{
		"Expired in the past",
		time.Now().Add(-time.Hour),
		time.Hour,
		false,
	},
	{
		"Expires in the period",
		time.Now().Add(time.Minute * 30),
		time.Hour,
		false,
	},
	{
		"Zero value time",
		time.Time{},
		time.Hour,
		false,
	},
}

func Test_Details_ValidFor(t *testing.T) {
	for _, tt := range expiryTests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Details{NotAfter: tt.expiry}
			assert.Equal(t, tt.want, s.ValidFor(tt.period))
		})
	}
}

func Test_Details_HasStapleFor(t *testing.T) {
	for _, tt := range expiryTests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Details{NextOcspUpdate: tt.expiry}
			assert.Equal(t, tt.want, s.HasStapleFor(tt.period))
		})
	}
}

func Test_Details_IsFor(t *testing.T) {
	type args struct {
		subject  string
		altNames []string
	}
	tests := []struct {
		name       string
		certNames  args
		queryNames args
		want       bool
	}{
		{
			"Subject only, matches",
			args{subject: "example.com"},
			args{subject: "example.com"},
			true,
		},
		{
			"Subject only, doesn't match",
			args{subject: "example.com"},
			args{subject: "example.org"},
			false,
		},
		{
			"Subject and alt, matching",
			args{
				"example.com",
				[]string{"example.org"},
			},
			args{
				"example.com",
				[]string{"example.org"},
			},
			true,
		},
		{
			"Subject and alt, swapped",
			args{
				"example.com",
				[]string{"example.org"},
			},
			args{
				"example.org",
				[]string{"example.com"},
			},
			false,
		},
		{
			"Subject and alt, alt doesn't match",
			args{
				"example.com",
				[]string{"example.org"},
			},
			args{
				"example.com",
				[]string{"example.net"},
			},
			false,
		},
		{
			"Subject and alt, checked against only subject",
			args{
				"example.com",
				[]string{"example.org"},
			},
			args{
				subject: "example.com",
			},
			false,
		},
		{
			"Subject only, checked against subject and alt",
			args{
				subject: "example.com",
			},
			args{
				"example.com",
				[]string{"example.org"},
			},
			false,
		},
		{
			"Extra alt in query",
			args{
				"example.com",
				[]string{"example.org"},
			},
			args{
				"example.com",
				[]string{"example.org", "example.net"},
			},
			false,
		},
		{
			"Extra alt in cert",
			args{
				"example.com",
				[]string{"example.org", "example.net"},
			},
			args{
				"example.com",
				[]string{"example.org"},
			},
			false,
		},
		{
			"Multiple alts, matching",
			args{
				"example.com",
				[]string{"example.org", "example.net"},
			},
			args{
				"example.com",
				[]string{"example.org", "example.net"},
			},
			true,
		},
		{
			"Multiple alts, different order",
			args{
				"example.com",
				[]string{"example.org", "example.net"},
			},
			args{
				"example.com",
				[]string{"example.net", "example.org"},
			},
			true,
		},
		{
			"Multiple alts, not matching",
			args{
				"example.com",
				[]string{"example.org", "example.net"},
			},
			args{
				"example.com",
				[]string{"example.org", "example.xyz"},
			},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Details{
				Subject:  tt.certNames.subject,
				AltNames: tt.certNames.altNames,
			}
			assert.Equal(t, tt.want, s.IsFor(tt.queryNames.subject, tt.queryNames.altNames))
		})
	}
}

func Test_Details_ShouldRenew(t *testing.T) {
	day := time.Hour * 24
	tests := []struct {
		name           string
		certificate    string
		notBefore      time.Time
		notAfter       time.Time
		ariRenewalTime time.Time
		want           bool
	}{
		// No ARI - renews with a third of the lifetime left, or 13 hours if that's longer
		{
			name:      "No ARI, more than a third of lifetime left",
			notBefore: time.Now().Add(-59 * day),
			notAfter:  time.Now().Add(31 * day),
			want:      false,
		},
		{
			name:      "No ARI, less than a third of lifetime left",
			notBefore: time.Now().Add(-61 * day),
			notAfter:  time.Now().Add(29 * day),
			want:      true,
		},
		{
			name:      "No ARI, short-lived cert with more than a third left",
			notBefore: time.Now().Add(-3 * day),
			notAfter:  time.Now().Add(3 * day),
			want:      false,
		},
		{
			name:      "No ARI, short-lived cert with less than a third left",
			notBefore: time.Now().Add(-5 * day),
			notAfter:  time.Now().Add(day),
			want:      true,
		},
		{
			name:      "No ARI, more than a third but less than 13 hours left",
			notBefore: time.Now().Add(-12 * time.Hour),
			notAfter:  time.Now().Add(12 * time.Hour),
			want:      true,
		},
		{
			name:      "No ARI, third of lifetime is under 13 hours but more than 13 hours left",
			notBefore: time.Now().Add(-10 * time.Hour),
			notAfter:  time.Now().Add(14 * time.Hour),
			want:      false,
		},
		{
			name:      "No ARI, new cert lasting less than 13 hours",
			notBefore: time.Now().Add(-time.Minute),
			notAfter:  time.Now().Add(6 * time.Hour),
			want:      false,
		},
		{
			name:      "No ARI, cert already expired",
			notBefore: time.Now().Add(-90 * day),
			notAfter:  time.Now().Add(-time.Hour),
			want:      true,
		},
		{
			// cert.pem is valid for a year
			name:        "No ARI or NotBefore, lifetime taken from certificate",
			certificate: certPem,
			notAfter:    time.Now().Add(200 * day),
			want:        false,
		},
		{
			name:        "No ARI or NotBefore, lifetime from certificate nearly over",
			certificate: certPem,
			notAfter:    time.Now().Add(100 * day),
			want:        true,
		},
		{
			name:        "No ARI or NotBefore, unparseable certificate",
			certificate: "not a certificate",
			notAfter:    time.Now().Add(200 * day),
			want:        true,
		},

		// With ARI - uses ARI renewal time
		{
			name:           "ARI in future, cert valid",
			notBefore:      time.Now().Add(-89 * day),
			notAfter:       time.Now().Add(day),
			ariRenewalTime: time.Now().Add(time.Hour),
			want:           false,
		},
		{
			name:           "ARI in past, cert valid",
			notBefore:      time.Now().Add(-day),
			notAfter:       time.Now().Add(89 * day),
			ariRenewalTime: time.Now().Add(-time.Hour),
			want:           true,
		},
		{
			name:           "ARI in past, cert already expired",
			notBefore:      time.Now().Add(-90 * day),
			notAfter:       time.Now().Add(-time.Hour),
			ariRenewalTime: time.Now().Add(-time.Minute * 30),
			want:           true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Details{
				Certificate:    tt.certificate,
				NotBefore:      tt.notBefore,
				NotAfter:       tt.notAfter,
				AriRenewalTime: tt.ariRenewalTime,
			}
			assert.Equal(t, tt.want, s.ShouldRenew())
		})
	}
}

//go:embed testdata/must-staple.pem
var mustStapleCertPem string

func Test_Details_RequiresStaple(t *testing.T) {
	details := Details{Certificate: mustStapleCertPem}
	assert.True(t, details.RequiresStaple())
}
