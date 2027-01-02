package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"runtime/debug"
	"runtime/pprof"
	"slices"
	"strings"
	"syscall"
	"time"

	"chameth.com/centauri/v2/internal/certificate"
	"chameth.com/centauri/v2/internal/config"
	"chameth.com/centauri/v2/internal/frontend"
	"chameth.com/centauri/v2/internal/metrics"
	"chameth.com/centauri/v2/internal/proxy"
	"github.com/csmith/envflag/v2"
	"github.com/csmith/legotapas/v2"
	"github.com/csmith/slogflags"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/log"
)

// certCheckInterval is how often the proxy manager re-checks the certificates for its routes.
const certCheckInterval = 12 * time.Hour

var (
	selectedFrontend     = flag.String("frontend", "tcp", "Frontend to listen on")
	selectedConfigSource = flag.String("config-source", "file", "Config source to use")
	trustedDownstreams   = flag.String(
		"trusted-downstreams",
		"",
		"Comma-separated list of CIDR ranges to trust X-Forwarded-For headers from",
	)
	idleTimeout     = flag.Duration("idle-timeout", 90*time.Second, "Idle connection timeout. Set to 0 to disable.")
	metricsPort     = flag.Int("metrics-port", 0, "Port to expose metrics endpoint on. Disabled by default.")
	debugCpuProfile = flag.String(
		"debug-cpu-profile",
		"",
		"File to write cpu profiling information to. Disabled by default.",
	)
	validate = flag.Bool("validate", false, "Validate config file and exit")

	configPath           = flag.String("config", "centauri.conf", "Path to config")
	configNetworkAddr    = flag.String("config-network-address", "", "Address to connect to for network config source")
	userDataPath         = flag.String("user-data", "user.pem", "Path to user data")
	certificateStoreType = flag.String("certificate-store-type", "json", "Type of certificate store to use")
	certificateStorePath = flag.String(
		"certificate-store",
		"certs.json",
		"Path to certificate store, when using the json certificate store",
	)
	certificateProv = flag.String(
		"certificate-providers",
		"lego selfsigned",
		"Space separated list of certificate providers to use by default in order of preference. "+
			"Join providers with + to use them together",
	)
	wildcardDomains = flag.String("wildcard-domains", "", "Space separated list of wildcard domains")
	useStaples      = flag.Bool("ocsp-stapling", false, "Enable OCSP response stapling")

	httpPort  = flag.Int("http-port", 8080, "Port to listen on for plain HTTP requests for the TCP frontend")
	httpsPort = flag.Int("https-port", 8443, "Port to listen on for HTTPS requests for the TCP frontend")

	tailscaleHostname = flag.String("tailscale-hostname", "centauri", "Hostname to use for the tailscale frontend")
	tailscaleKey      = flag.String("tailscale-key", "", "Auth key to use when connecting to tailscale")
	tailscaleMode     = flag.String(
		"tailscale-mode",
		"http",
		"Whether to serve plain http on tailscale networks, or https with a redirect from http",
	)
	tailscaleDir            = flag.String("tailscale-dir", "", "Directory to use to persist tailscale state")
	tailscaleTrustedOrigins = flag.String(
		"tailscale-trusted-origins",
		"",
		"Space separated list of origins allowed to make cross-origin requests to the tailscale frontend",
	)

	redisAddress = flag.String(
		"redis-address",
		"localhost:6379",
		"Address of the Redis server, when using the redis certificate store",
	)
	redisUsername = flag.String(
		"redis-username",
		"",
		"Username for the Redis server, when using the redis certificate store",
	)
	redisPassword = flag.String(
		"redis-password",
		"",
		"Password for the Redis server, when using the redis certificate store",
	)
	redisDB        = flag.Int("redis-db", 0, "Redis database number, when using the redis certificate store")
	redisKeyPrefix = flag.String(
		"redis-key-prefix",
		"centauri",
		"Prefix for keys, when using the redis certificate store",
	)
	redisUseTLS = flag.Bool("redis-tls", false, "Use TLS when connecting to the Redis server")

	dnsProviderName         = flag.String("dns-provider", "", "DNS provider to use for ACME DNS-01 challenges")
	acmeEmail               = flag.String("acme-email", "", "Email address for ACME account")
	acmeExternalAccountKid  = flag.String("acme-external-kid", "", "Key ID for ACME external account binding")
	acmeExternalAccountHmac = flag.String(
		"acme-external-hmac",
		"",
		"Base64-url-encoded HMAC for ACME external account binding",
	)
	acmeProviders = flag.String(
		"acme-providers",
		"",
		"Semicolon separated list of ACME providers, in place of the settings for a single one",
	)
	acmeDirectory          = flag.String("acme-directory", lego.DirectoryURLLetsEncrypt, "ACME directory to use")
	acmeProfile            = flag.String("acme-profile", "", "Profile to use when requesting a certificate")
	acmeKeyType            = flag.String("acme-key-type", "EC384", "Type of key to use for ACME certificates")
	acmeAccountKeyType     = flag.String("acme-account-key-type", "EC384", "Type of key to use for the ACME account")
	acmeDisablePropagation = flag.Bool(
		"acme-disable-propagation-check",
		false,
		"Prevents the ACME client from checking that DNS propagation was successful",
	)
	acmePropagationDelay = flag.Duration(
		"acme-propagation-delay",
		10*time.Second,
		"Length of time to wait for propagation if ACME_DISABLE_PROPAGATION_CHECK is enabled",
	)
	acmeResolvers = flag.String(
		"acme-resolvers",
		"",
		"Comma separated list of nameservers to use for DNS checks. Each should be specified as a host:port pair",
	)
	acmeOverallLimit = flag.Int(
		"acme-overall-request-limit",
		18,
		"Maximum number of requests to send to the ACME server per second",
	)
	acmeObtainInterval = flag.Duration(
		"acme-obtain-interval",
		0,
		"Minimum duration between certificate issuance requests. Set to 0 to disable.",
	)
	acmeOverallTimeout = flag.Duration(
		"acme-overall-timeout",
		10*time.Minute,
		"Maximum time to spend on ACME operations",
	)
)

func main() {
	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	if err := run(os.Args[1:], signalChan); err != nil {
		slog.Error("Centauri encountered a fatal error", "error", err)
		os.Exit(1)
	}
}

func run(args []string, signalChan <-chan os.Signal) error {
	envflag.Parse(envflag.WithArguments(args))
	initLogging()
	slog.Info("Starting centauri", "version", version())

	if *debugCpuProfile != "" {
		slog.Warn("Running with CPU profiling. This will heavily impact performance.", "target", *debugCpuProfile)
		cpuFile, err := os.Create(*debugCpuProfile)
		if err != nil {
			return fmt.Errorf("could not create file for cpu profiling: %w", err)
		}
		defer cpuFile.Close()

		if err := pprof.StartCPUProfile(cpuFile); err != nil {
			return fmt.Errorf("could not start CPU profile: %w", err)
		}
		defer pprof.StopCPUProfile()
	}

	errChan := make(chan error)

	legoConfigs, err := createLegoConfigs()
	if err != nil {
		return err
	}

	providers := append(slices.Collect(maps.Keys(legoConfigs)), certificate.SelfSignedProvider)
	preferredProviders, err := parsePreferredProviders(providers)
	if err != nil {
		return err
	}

	configSource, err := createConfigSource(*selectedConfigSource, providers)
	if err != nil {
		return fmt.Errorf("invalid config source specified: %v", err)
	}

	if *validate {
		return configSource.Validate()
	}

	f, err := createFrontend(*selectedFrontend)
	if err != nil {
		return fmt.Errorf("invalid frontend specified: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var provider proxy.CertificateProvider
	legoConnected := make(chan struct{}, 1)
	if f.UsesCertificates() {
		var err error
		provider, err = certProvider(ctx, legoConfigs, preferredProviders, legoConnected)
		if err != nil {
			return fmt.Errorf("error creating certificate providers: %v", err)
		}
	}

	downstreams, err := proxy.ParseCIDRList(*trustedDownstreams)
	if err != nil {
		return fmt.Errorf("could not parse trusted downstreams: %w", err)
	}

	proxyManager := proxy.NewManager(provider)
	recorder := metrics.NewRecorder()
	rewriter := proxy.NewRewriter(downstreams, recorder.TrackBlockedUpstream)

	if err := configSource.Start(context.Background(), proxyManager.SetRoutes, errChan); err != nil {
		return fmt.Errorf("failed to start config source: %v", err)
	}

	if f.UsesCertificates() {
		go proxyManager.MonitorCertificates(context.Background(), certCheckInterval)
		go checkCertificatesOnConnect(ctx, legoConnected, proxyManager)
	}

	if err := f.Serve(&frontend.Context{
		Manager:     proxyManager,
		Rewriter:    rewriter,
		Recorder:    recorder,
		ErrChan:     errChan,
		IdleTimeout: *idleTimeout,
	}); err != nil {
		return fmt.Errorf("failed to start frontend: %v", err)
	}

	metricsChan := make(chan struct{}, 1)
	if *metricsPort > 0 {
		serveMetrics(recorder, metricsChan, errChan)
	}

	for {
		select {
		case sig := <-signalChan:
			switch sig {
			case syscall.SIGHUP:
				slog.Info("Received signal, reloading config...", "signal", sig)
				configSource.Reload()
			case syscall.SIGINT, syscall.SIGTERM:
				slog.Info("Received signal, stopping frontend...", "signal", sig)
				metricsChan <- struct{}{}
				configSource.Stop(context.Background())
				f.Stop(context.Background())
				slog.Info("Frontend stopped. Goodbye!")
				return nil
			}
		case err := <-errChan:
			if f != nil {
				f.Stop(context.Background())
			}
			if configSource != nil {
				configSource.Stop(context.Background())
			}
			return err
		}
	}
}

func checkCertificatesOnConnect(ctx context.Context, connected <-chan struct{}, manager *proxy.Manager) {
	for {
		select {
		case <-connected:
			slog.Info("Checking for certificate validity now ACME server is available...")
			manager.CheckCertificates(ctx)
		case <-ctx.Done():
			return
		}
	}
}

func initLogging() {
	log.SetDefault(
		slogflags.Logger(slogflags.WithOldLogLevel(slog.LevelDebug), slogflags.WithSetDefault(true)).With(
			"component",
			"lego",
		),
	)
}

func version() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		return buildVersion(info)
	}
	return "unknown"
}

// pseudoVersion matches the versions Go generates for commits that aren't tagged.
var pseudoVersion = regexp.MustCompile(`^v\d+\.(0\.0-|\d+\.\d+-([^+]*\.)?0\.)\d{14}-[0-9a-f]{12}$`)

// buildVersion returns the release tag for unmodified builds of a release, or the commit hash for others.
func buildVersion(info *debug.BuildInfo) string {
	settings := make(map[string]string)
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}

	version := info.Main.Version
	dirty := settings["vcs.modified"] == "true" || strings.HasSuffix(version, "+dirty")
	if strings.HasPrefix(version, "v") && !dirty && !pseudoVersion.MatchString(version) {
		return version
	}
	if revision := settings["vcs.revision"]; revision != "" {
		return revision
	}
	return "unknown"
}

func createFrontend(name string) (frontend.Frontend, error) {
	switch strings.ToLower(name) {
	case "tcp":
		return frontend.NewTCP(*httpPort, *httpsPort)
	case "tailscale":
		return frontend.NewTailscale(frontend.TailscaleOptions{
			Hostname:       *tailscaleHostname,
			AuthKey:        *tailscaleKey,
			Mode:           *tailscaleMode,
			Dir:            *tailscaleDir,
			TrustedOrigins: strings.Fields(*tailscaleTrustedOrigins),
		})
	default:
		return nil, fmt.Errorf("unknown frontend: %s", name)
	}
}

// routeSource provides routes to the proxy manager from some origin, and may keep them updated over time.
type routeSource interface {
	// Start begins providing routes, invoking updateRoutes whenever a new set of routes becomes available.
	// Errors that occur after starting are reported on errChan. Start returns an error if the source
	// cannot be started at all.
	Start(ctx context.Context, updateRoutes config.RouteUpdater, errChan chan<- error) error
	// Stop shuts the source down.
	Stop(ctx context.Context)
	// Reload requests an immediate refresh of the routes, if the source supports it.
	Reload()
	// Validate checks that the source is correctly configured, without starting it.
	Validate() error
}

func createConfigSource(name string, providers []string) (routeSource, error) {
	switch strings.ToLower(name) {
	case "file":
		return config.NewFileSource(*configPath, providers), nil
	case "network":
		return config.NewNetworkSource(*configNetworkAddr, providers), nil
	default:
		return nil, fmt.Errorf("unknown config source: %s", name)
	}
}

func createCertificateStore(name string) (certificate.Store, error) {
	switch strings.ToLower(name) {
	case "json":
		return certificate.NewStore(*certificateStorePath)
	case "redis":
		return certificate.NewRedisStoreFromOptions(certificate.RedisOptions{
			Addr:      *redisAddress,
			Username:  *redisUsername,
			Password:  *redisPassword,
			DB:        *redisDB,
			KeyPrefix: *redisKeyPrefix,
			UseTLS:    *redisUseTLS,
		})
	default:
		return nil, fmt.Errorf("unknown certificate store: %s", name)
	}
}

// createLegoConfigs returns the config for each ACME provider, keyed by name, without a DNS provider.
func createLegoConfigs() (map[string]*certificate.LegoSupplierConfig, error) {
	keyType, err := certcrypto.ToKeyType(*acmeKeyType)
	if err != nil {
		return nil, fmt.Errorf("invalid ACME key type: %w", err)
	}

	accountKeyType, err := certcrypto.ToKeyType(*acmeAccountKeyType)
	if err != nil {
		return nil, fmt.Errorf("invalid ACME account key type: %w", err)
	}

	single := certificate.LegoSupplierConfig{
		Path:                    *userDataPath,
		Email:                   *acmeEmail,
		DirUrl:                  *acmeDirectory,
		KeyType:                 keyType,
		AccountKeyType:          accountKeyType,
		DisablePropagationCheck: *acmeDisablePropagation,
		PropagationDelay:        *acmePropagationDelay,
		Profile:                 *acmeProfile,
		ExternalAccountKid:      *acmeExternalAccountKid,
		ExternalAccountHmac:     *acmeExternalAccountHmac,
		OverallRequestLimit:     *acmeOverallLimit,
		ObtainInterval:          *acmeObtainInterval,
		Resolvers:               certificate.ParseResolvers(*acmeResolvers),
		Timeout:                 *acmeOverallTimeout,
	}
	if *acmeProviders == "" {
		return map[string]*certificate.LegoSupplierConfig{certificate.LegoProvider: &single}, nil
	}

	var conflicts []string
	flag.Visit(func(f *flag.Flag) {
		if name, ok := strings.CutPrefix(f.Name, "acme-"); ok && certificate.IsLegoProviderSetting(name) {
			conflicts = append(conflicts, f.Name)
		}
	})
	if len(conflicts) > 0 {
		return nil, fmt.Errorf("acme-providers can't be used with: %s", strings.Join(conflicts, ", "))
	}

	configs, err := certificate.ParseLegoProviders(*acmeProviders, single)
	if err != nil {
		return nil, fmt.Errorf("invalid ACME providers: %w", err)
	}
	return configs, nil
}

func parsePreferredProviders(defined []string) ([][]string, error) {
	var res [][]string
	for option := range strings.FieldsSeq(*certificateProv) {
		providers, err := config.ParseProviders(option, defined)
		if err != nil {
			return nil, fmt.Errorf("invalid certificate providers: %w", err)
		}
		res = append(res, providers)
	}
	return res, nil
}

// certProvider assembles the certificate provider from the configured store and suppliers. If no DNS provider
// is configured, a warning is logged and only the selfsigned supplier is used. Otherwise, the lego suppliers
// connect to their ACME servers, and legoConnected is notified when that only succeeds after startup.
func certProvider(
	ctx context.Context,
	legoConfigs map[string]*certificate.LegoSupplierConfig,
	preferredProviders [][]string,
	legoConnected chan<- struct{},
) (proxy.CertificateProvider, error) {
	store, err := createCertificateStore(*certificateStoreType)
	if err != nil {
		return nil, fmt.Errorf("certificate store error: %v", err)
	}

	if *dnsProviderName == "" {
		slog.Warn("Unable to create ACME certificate suppliers: no DNS provider specified")
		legoConfigs = nil
	} else if dnsProvider, err := legotapas.CreateProvider(*dnsProviderName); err != nil {
		return nil, fmt.Errorf("unable to create DNS provider %s: %w", *dnsProviderName, err)
	} else {
		for _, legoConfig := range legoConfigs {
			legoConfig.DnsProvider = dnsProvider
		}
	}

	provider, err := certificate.NewProvider(ctx,
		certificate.ProviderConfig{
			Store: store,
			Lego:  legoConfigs,
			OnLegoConnected: func() {
				select {
				case legoConnected <- struct{}{}:
				default:
				}
			},
			PreferredSuppliers: preferredProviders,
			WildcardDomains:    strings.Split(*wildcardDomains, " "),
			UseStaples:         *useStaples,
		},
	)
	if err != nil {
		return nil, err
	}
	return provider, nil
}

func serveMetrics(recorder *metrics.Recorder, shutdownChan <-chan struct{}, errChan chan<- error) {
	mux := http.NewServeMux()
	mux.Handle("/metrics", recorder.Handler())
	s := frontend.NewServer(mux, errChan, *idleTimeout)

	go func() {
		slog.Info("Starting metrics server", "port", *metricsPort)
		if listener, err := (&net.ListenConfig{}).Listen(
			context.Background(),
			"tcp",
			fmt.Sprintf(":%d", *metricsPort),
		); err != nil {
			errChan <- fmt.Errorf("failed to listen on port %d: %w", *metricsPort, err)
		} else {
			s.Start(listener)
		}
	}()

	go func() {
		<-shutdownChan
		s.Stop(context.Background())
	}()
}
