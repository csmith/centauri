package certificate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
)

const (
	// LegoProvider is the name of the provider defined by the single-server ACME settings.
	LegoProvider = "lego"
	// SelfSignedProvider is the name of the built-in provider of self-signed certificates.
	SelfSignedProvider = "selfsigned"
)

// ProviderConfig contains everything needed to assemble a certificate provider.
type ProviderConfig struct {
	// Store is where certificates are persisted.
	Store Store
	// Lego is used to create ACME-backed suppliers, keyed by name. NewProvider waits briefly for each supplier's
	// first attempt to connect to its ACME server; if that doesn't succeed, it keeps retrying with backoff in
	// the background. Until then, previously obtained certificates are still served, but new ones cannot be
	// obtained.
	Lego map[string]*LegoSupplierConfig
	// OnLegoConnected, if set, is called each time a lego supplier connects to its ACME server after NewProvider
	// has returned. It may be called concurrently.
	OnLegoConnected func()
	// PreferredSuppliers lists the options for which suppliers to use, in order of preference. Each is the names of
	// one or more suppliers to use together.
	PreferredSuppliers [][]string
	// WildcardDomains lists domains for which a single wildcard certificate should be requested.
	WildcardDomains []string
	// UseStaples enables requesting OCSP staples from suppliers.
	UseStaples bool
}

// NewProvider assembles a certificate provider from the given configuration: a certificate Manager backed
// by the configured store and suppliers, wrapped in a WildcardResolver. The context controls the lifetime
// of any background connection attempts.
func NewProvider(ctx context.Context, config ProviderConfig) (*WildcardResolver, error) {
	suppliers := make(map[string]Supplier)
	suppliers[SelfSignedProvider] = NewSelfSignedSupplier()

	var legoSuppliers []*LegoSupplier
	for name, legoConfig := range config.Lego {
		legoSupplier, err := NewLegoSupplier(legoConfig)
		if err != nil {
			return nil, fmt.Errorf("unable to create %s certificate supplier: %w", name, err)
		}

		suppliers[name] = legoSupplier
		legoSuppliers = append(legoSuppliers, legoSupplier)
	}

	var wg sync.WaitGroup
	for _, legoSupplier := range legoSuppliers {
		wg.Go(func() { connectLego(ctx, legoSupplier, config.OnLegoConnected) })
	}
	wg.Wait()

	return NewWildcardResolver(
		NewManager(config.Store, suppliers, config.PreferredSuppliers, config.UseStaples),
		config.WildcardDomains,
	), nil
}

// legoStartupWait is the maximum time to wait for the first attempt to connect to the ACME server.
const legoStartupWait = 10 * time.Second

// connectLego connects the supplier to its ACME server in the background, waiting up to legoStartupWait for
// the first attempt to finish. If the supplier connects after that, onConnected is called.
func connectLego(ctx context.Context, supplier *LegoSupplier, onConnected func()) {
	attempted := make(chan struct{})
	connected := make(chan struct{})
	go func() {
		if err := supplier.connectWithBackoff(ctx, attempted); err != nil {
			slog.Debug("Stopped connecting to ACME server", "error", err)
			return
		}
		close(connected)
	}()

	select {
	case <-attempted:
	case <-time.After(legoStartupWait):
		slog.Warn(
			"ACME server is slow to respond, continuing to connect in the background",
			"directory", supplier.config.DirUrl,
			"waited", legoStartupWait,
		)
	}

	if _, err := supplier.currentCertifier(); err == nil || onConnected == nil {
		return
	}

	go func() {
		select {
		case <-connected:
			onConnected()
		case <-ctx.Done():
		}
	}()
}

// legoProviderSettings are the settings that can be given for each provider in the acme-providers option. Each has
// the name of the flag for the equivalent single-server setting, without its "acme-" prefix.
var legoProviderSettings = map[string]func(config *LegoSupplierConfig, value string) error{
	"directory":     func(c *LegoSupplierConfig, v string) error { c.DirUrl = v; return nil },
	"email":         func(c *LegoSupplierConfig, v string) error { c.Email = v; return nil },
	"external-hmac": func(c *LegoSupplierConfig, v string) error { c.ExternalAccountHmac = v; return nil },
	"external-kid":  func(c *LegoSupplierConfig, v string) error { c.ExternalAccountKid = v; return nil },
	"profile":       func(c *LegoSupplierConfig, v string) error { c.Profile = v; return nil },
	"account-key-type": func(c *LegoSupplierConfig, v string) (err error) {
		c.AccountKeyType, err = certcrypto.ToKeyType(v)
		return err
	},
	"key-type": func(c *LegoSupplierConfig, v string) (err error) {
		c.KeyType, err = certcrypto.ToKeyType(v)
		return err
	},
	"obtain-interval": func(c *LegoSupplierConfig, v string) (err error) {
		c.ObtainInterval, err = time.ParseDuration(v)
		return err
	},
	"overall-request-limit": func(c *LegoSupplierConfig, v string) (err error) {
		c.OverallRequestLimit, err = strconv.Atoi(v)
		return err
	},
}

// IsLegoProviderSetting reports whether the setting can be given for each provider in the acme-providers option.
func IsLegoProviderSetting(name string) bool {
	_, ok := legoProviderSettings[name]
	return ok
}

// ParseLegoProviders parses a semicolon-delimited list of ACME providers, as accepted by the acme-providers option,
// and returns their configs keyed by name. Settings that a provider doesn't specify are taken from defaults, except
// that each provider has its own Path, derived from the default one.
func ParseLegoProviders(input string, defaults LegoSupplierConfig) (map[string]*LegoSupplierConfig, error) {
	res := make(map[string]*LegoSupplierConfig)
	for definition := range strings.SplitSeq(input, ";") {
		fields := strings.Fields(definition)
		if len(fields) == 0 {
			continue
		}

		name, config, err := parseLegoProvider(fields, defaults)
		if err != nil {
			return nil, err
		}
		if _, ok := res[name]; ok {
			return nil, fmt.Errorf("provider %q is defined more than once", name)
		}
		res[name] = config
	}

	if len(res) == 0 {
		return nil, errors.New("no providers defined")
	}
	return res, nil
}

var providerNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func parseLegoProvider(fields []string, defaults LegoSupplierConfig) (string, *LegoSupplierConfig, error) {
	settings := make(map[string]string)
	for _, field := range fields {
		// Errors don't include the field, as it may be part of a secret.
		key, value, _ := strings.Cut(field, "=")
		if value == "" {
			return "", nil, errors.New("each provider must be a space-delimited list of key=value pairs")
		}
		if _, ok := settings[key]; ok {
			return "", nil, fmt.Errorf("setting %q is given more than once for the same provider", key)
		}
		settings[key] = value
	}

	name := settings["name"]
	delete(settings, "name")
	if name == "" {
		return "", nil, errors.New("every provider must have a name")
	}
	if !providerNamePattern.MatchString(name) {
		return "", nil, fmt.Errorf(
			"invalid provider name %q: must be letters, digits, dots, hyphens and underscores",
			name,
		)
	}
	if name == SelfSignedProvider {
		return "", nil, fmt.Errorf("provider name %q is reserved", name)
	}

	config := defaults
	config.Path = accountPath(defaults.Path, name)
	for _, key := range slices.Sorted(maps.Keys(settings)) {
		set, ok := legoProviderSettings[key]
		if !ok {
			return "", nil, fmt.Errorf("unknown setting %q for provider %q", key, name)
		}
		if err := set(&config, settings[key]); err != nil {
			return "", nil, fmt.Errorf("invalid %s for provider %q: %w", key, name, err)
		}
	}
	return name, &config, nil
}

func accountPath(base string, name string) string {
	if name == LegoProvider {
		return base
	}
	ext := filepath.Ext(base)
	return strings.TrimSuffix(base, ext) + "-" + name + ext
}
