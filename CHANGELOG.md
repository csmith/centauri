# Changelog

## Unreleased

- Add an `ACME_PROVIDERS` setting to define several ACME providers, each with its
  own directory, profile, key type and account
- Routes can have certificates from several providers, with each client served the
  first it supports. Join providers with `+` in `CERTIFICATE_PROVIDERS` or a
  route's `provider`
- Unknown names in `CERTIFICATE_PROVIDERS` or a route's `provider` are now errors
- Changing `ACME_DIRECTORY` now replaces certificates from the old directory
- Warnings about failed upstream requests now include the route, the upstream
  and the reason for the failure
- Requests with malformed targets or hosts are now rejected with a 400 error.
  Some could make an upstream serve a virtual host that Centauri doesn't route
  to, or generate links to another site
- Certificates lasting around a day are now renewed earlier when the ACME server
  doesn't give a renewal time, so they don't expire first
- The version is now logged at startup
- A route's `header` rules now apply to its `redirect-to-primary` redirects
- Query parameters containing `;` or an invalid `%` escape are now passed to
  upstreams
- Responses replaced using `on_error` now keep their `WWW-Authenticate` headers
- Connecting to the network config server now times out after 10 seconds

## 2.13.0 - 2026-12-18

- Stored certificates from before 2.7.0, which have no provider recorded, are
  no longer used
- Add `ACME_KEY_TYPE` and `ACME_ACCOUNT_KEY_TYPE` settings to choose the key
  types used for certificates and the ACME account, including ML-DSA keys
- Fix certificates valid for less than 30 days being renewed at every check
  when the ACME server doesn't give a renewal time; they're now renewed with a
  third of their lifetime left
- The certificate store and ACME account files are now written atomically, so
  an interrupted write can't corrupt them. Their directory must be writable,
  so containers need the folder mounted in rather than the individual files
- Fix config reloads during a certificate check potentially crashing
- Dependency updates

## 2.12.3 - 2026-12-12

- Update golang.org/x/net to 0.64.0 (GO-2026-7051)

## 2.12.2 - 2026-12-11

- Update to Go 1.27.5 (GO-2026-7051, CVE-2026-97044)
- Dependency updates

## 2.12.1 - 2026-12-04

- Bump Tailscale version to enable PQC handshakes
- Dependency updates

## 2.12.0 - 2026-11-29

### Security hardening

- The Tailscale frontend now rejects cross-origin browser requests with unsafe
  methods. Trusted origins can be configured with `TAILSCALE_TRUSTED_ORIGINS`
- Stop `h2c` upgrades being passed to upstreams, which could allow requests
  to smuggle unsanitised headers
- Sensitive headers with dots in their name in place of hyphens (e.g. `X.Real.IP`)
  are now sanitised

### Other changes

- Docs now recommend using lego's own build tags for single-provider builds
  (e.g. `-tags lego_dnslight,lego_dns_httpreq`)
- Changing the configured directory or e-mail address will now reregister the
  ACME user
- Fix rapid config reloads potentally starting overlapping checks
- New routes whose first certificate request failed are now retried sooner

## 2.11.0 - 2026-11-24

- Show tailscale's internal logs at debug level
- Fix comments without a space after the `#` being rejected
- Fix `header` rules with extra spaces being silently ignored, and reject
  invalid header names
- Fix wildcard domains getting a separate certificate for each route that
  covers the same names
- Fix self-signed certificates being saved again on every certificate check
- Fix a new ACME account not being saved if the first save failed
- Update OpenTelemetry to 1.47.0 (GO-2026-6974)

## 2.10.1 - 2026-11-12

- Update to Go 1.27.4

## 2.10.0 - 2026-11-08

### Security hardening

- Centauri now refuses to connect to anything except the upstreams in its
  config, and counts blocked attempts in the new
  `centauri_upstream_blocked_total` metric
- Centauri now strips more client-supplied headers before proxying, including
  all `X-Forwarded-*` and `Tailscale-*` headers, headers with underscores, and
  other client or URL headers such as `CF-Connecting-IP` and `X-Original-URL`
- `X-Forwarded-*` headers other than `-For`, `-Host` and `-Proto` are now only
  passed on from trusted downstreams
- Redirects from `on_error` upstreams are now only followed if they stay on
  the same upstream

### Other changes

- Validate upstream addresses and route domains when the config is loaded
- Ignore extra spaces between domains, and trailing dots on route domains and
  hosts
- Route each request once, so a config reload doesn't affect requests in
  flight
- The `TRUSTED_DOWNSTREAMS` docs no longer suggest trusting all private
  networks

### Bug fixes

- Fix only the first `X-Forwarded-For` header from trusted downstreams being
  passed on
- Fix client headers leaking to `on_error` upstreams, and hop-by-hop headers
  leaking from `on_error` responses
- Fix client cancellations being counted and logged as `502`s
- Fix `centauri_response_total`'s `route` label being taken from
  `X-Forwarded-Host`
- Fix `redirect-to-primary` looping when the primary domain has capital
  letters
- Fix HTTP-to-HTTPS redirects decoding encoded characters in the path
- Fix self-signed certificates reusing a serial number, which Firefox rejects
  after renewal
- Fix Redis errors being treated as missing certificates, which caused
  unnecessary new certificate requests
- Fix a data race on the fallback route when reloading config
- Fix the network config source sometimes leaving its connection open when
  stopped

## 2.9.3 - 2026-11-06

- Dependency updates

## 2.9.2 - 2026-10-30 

### Changes

- If a DNS provider is configured, Centauri now always uses lego for
  certificates. Previously, if the ACME server couldn't be reached at startup,
  Centauri silently fell back to self-signed certificates. It now keeps
  serving existing certificates and retries connecting in the background,
  obtaining any new certificates once it succeeds.
  ([issue #99](https://github.com/csmith/centauri/issues/99))
- Centauri now fails to start if the configured DNS provider or lego user
  data can't be loaded, instead of falling back to self-signed certificates.
- Requests for hosts with no matching route are now rejected before reaching
  the reverse proxy, and are logged at debug level instead of as warnings.
- Config parse errors now include the line number of the problem.

### Fixed

- Fixed handling of absolute URLs in requests for unknown hosts.
- Updated golang.org/x/net (an indirect dependency) to fix HTML parsing
  vulnerabilities.

## 2.9.1 - 2026-10-20

- Updated to Go 1.27.3 and base image 1.20261020.1, which include fixes
  for the eMudhra intermediate CA compromise.
- Updated gRPC (an indirect dependency) to fix HTTP/2 vulnerabilities.

## 2.9.0 - 2026-09-6

- Recursive checks for TXT propagation are now disabled when using lego for
  DNS-01 challenges. These checks became enabled by default in lego v5
  (included since Centauri v2.7.0), and can cause delays or timeouts when
  recursive resolvers cache NXDOMAIN responses across qtypes, as they should.
  See [this lego discussion](https://github.com/go-acme/lego/discussions/3261)
  for more details. Thanks to @tsumaru720 for help debugging.

## 2.8.0 - 2026-08-18 

### New features

- Added the `on_error` route directive, which maps an error status code to an
  upstream that should generate the response for it. For example,
  `on_error 502 error-pages:8080` serves the response body from
  `error-pages:8080` whenever the route's upstream is unreachable, allowing
  e.g. a JSON error document to be served for APIs. See
  [docs/routes.md](docs/routes.md) for more details.
- Added a Redis-backed certificate store, allowing multiple Centauri
  instances to share a single set of certificates. Enable by setting
  `-certificate-store-type` / `CERTIFICATE_STORE_TYPE` to `redis`, and
  configure the Redis connection with the `REDIS_*` options. See
  [docs/setup.md](docs/setup.md) for more details.
- The new `noredis` build tag removes the Redis client from the binary for
  deployments that only need the default JSON certificate store. See
  [docs/buildtags.md](docs/buildtags.md) for more details.

### Changes

- Flags for optional components (the Redis certificate store and the TCP
  and tailscale frontends) are now always defined, even in binaries built
  without those components.
- Route `header` rules are now applied to error responses (such as the
  default 502 page) in addition to normal upstream responses.

### Bug fixes

- Fixed builds with the `notcp` or `notailscale` build tags failing to
  compile. Binaries built without a frontend now also report an error.

## 2.7.0 - 2026-06-18

### New features

- Added support for external account binding when registering with an
  ACME server. Setting `ACME_EXTERNAL_KID` and `ACME_EXTERNAL_HMAC` will
  enable. See [docs/setup.md](docs/setup.md) for more details.
- Added `ACME_PROPAGATION_DELAY` setting to control how long the ACME
  client waits for DNS propagation if `ACME_DISABLE_PROPAGATION_CHECK` is
  enabled.
- Added `ACME_OVERALL_REQUEST_LIMIT` to limit the number of requests
  sent to the ACME server per second. This was previously always set to
  18, but that is too high for some providers.
- Added `ACME_RESOLVERS` to explicitly set DNS resolvers for use in
  DNS challenges.
- Added `subject` directive to allow routes to specify the exact
  certificate subject they want requested.
- Added `ACME_OVERALL_TIMEOUT` to limit the maximum time spent on
  ACME operations. This helps with providers that send an obnoxiously
  large `Retry-After` header.
- Added `ACME_OBTAIN_INTERVAL` to limit the rate at which new certificates
  are issued.

### Behaviour changes

- Centauri will now ensure that newly issued certificates are only
  used for routes with the same provider. Existing certificates will
  continue to be used until they are naturally replaced. This addresses
  an issue in niche cases where multiple routes use the same name due
  to the `WILDCARD_DOMAINS` setting, but have different configured providers.
  Previously, the first route to generate a certificate would "win",
  and all matching routes would use that certificate until renewal,
  even if they were configured to use a different provider.
- Disabling propagation checks will now avoid querying DNS at all,
  and show an appropriate log message.
- Updated TLS configuration to latest Mozilla intermediate recommendation

## 2.6.1 - 2026-05-09

- Fix crash if the ACME server returns an ARI update window with
  start >= end

## 2.6.0 - 2026-04-22

- Centauri now accepts empty configs from the network config source
- If Centauri doesn't have any routes to serve it will log a warning

## 2.5.0 - 2026-04-04

- Dependency updates
- Fix a data race when updating routes. This should not have actually had
  any effect, but was undefined behaviour per the go memory model.

## 2.4.0 - 2025-12-24

### New features

- Support for network-based configuration. When `-config-source` / `CONFIG_SOURCE`
  is set to `network`, Centauri will attempt to connect out to the address
  specified in `-config-network-address` / `CONFIG_NETWORK_ADDRESS`. The initial
  config must be provided within 10 seconds of connection, and then any future
  updates can be pushed as needed. The protocol is documented in
  [docs/network-config.md](docs/network-config.md).

## 2.3.0 - 2025-12-08

### New features

- Support for the ACME Renewal Information (ARI) standard. Centauri will now
  automatically poll ARI to decide when a certificate should be renewed. If
  the ACME server doesn't support ARI then the existing behaviour is preserved
  (renewing 30 days before expiry). This helps to recover if a certificate is
  revoked, and makes it easier to deal with shorter-lived certificates.
- Support for passing a profile when requesting a certificate. This can be used
  to opt in to different certificate configurations offered by the ACME service
  (e.g. adopting shorter-lived certificates before it's mandatory). Set using
  the `-acme-profile` flag or `ACME_PROFILE` env var.

## 2.2.0 - 2025-09-21

### New features

- Routes with multiple domains can now have a `redirect-to-primary` directive,
  which will redirect all requests to the primary (first listed) domain.
  ([issue #205](https://github.com/csmith/centauri/issues/205))

## 2.1.1 - 2025-09-17

### New features

- Added `-trusted-downstreams` flag (`TRUSTED_DOWNSTREAMS` env var) for trusting
  `X-Forwarded-*` headers from certain clients (useful when Centauri is behind
  another proxy).

### Other changes

- Reverted changes to write and idle timeouts from `2.0.1`. These were
  interfering with upstream services that expect clients to stay connected
  for a long time (e.g. long polling).

## 2.1.0 - 2025-08-03

### New features

- Added `-validate` flag (or `VALIDATE` env var) that simply validates
  the config file and then exits.

### Other changes

- Tailscale log messages intended for the user (such as authentication links)
  will now be shown as INFO level log messages, instead of DEBUG.
- Dependency updates.

## 2.0.1 - 2025-06-30

### Bug fixes

- Fixed a rare issue when Centauri reloads its config several times in quick
  succession while also renewing certificates. In these circumstances, Centauri
  could stop answering requests until the certificate finished being renewed.

### Other changes

- Centauri now enforces read, write and idle timeouts on incoming HTTP
  connections. This reduces the potential effect of badly configured or
  deliberately malicious clients.
- Centauri now logs when it finishes obtaining a certificate or OCSP
  staple. Previously it just logged when starting the process.
- If Centauri is sent a SIGHUP signal while it is in the process of (re)loading
  its config, it will queue up another reload instead of executing them
  concurrently. Any further HUPs will be ignored until the queued reload
  executes. This may cause a slight delay in how quickly route changes are
  applied (if, for example, the first config reload requires new certificates
  to be obtained), but drastically increases stability.

## 2.0.0 - 2025-06-01

### Breaking changes

- The default paths used within the Docker image have changed:
    - Centauri's config is now loaded from `/centauri.conf`
      (previously: `/home/nonroot/centauri.conf`)
    - ACME user data is stored in `/data/user.pem`
      (previously: `/home/nonroot/user.pem`)
    - Certificates are stored in `/data/certs.json`
      (previously: `/home/nonroot/certs.json`)
    - Tailscale state is now stored in `/data/tailscale/`
      (previously: `/home/nonroot/.config/tsnet___centauri/`)
- Centauri will no longer accept configurations that:
    - define a route with no upstreams, or
    - define a route with no domains.

### Features

- Added `TAILSCALE_DIR` setting to specify where Tailscale stores its
  state. If not set, uses the previous behaviour of a folder underneath
  the user config directory.
- Centauri now uses structured logging. This allows you to filter logs by
  level (using the `LOG_LEVEL` setting), change the output format to JSON
  (using the `LOG_FORMAT` setting). The default log level is `INFO`; a
  lot of the more spammy day-to-day log lines are now `DEBUG` and hidden by
  default.

### Other changes

- The `FRONTEND` setting is now case-insensitive.
- Added `ACME_DISABLE_PROPAGATION_CHECK` setting, which stops the ACME
  client from querying DNS servers to make sure the challenge records
  have propagated. This shouldn't be needed in normal use, but is handy
  for testing.
- Added `DEBUG_CPU_PROFILE` setting, which will write out a CPU profile
  to the given file. Shouldn't be used in production deployments!

## 1.2.0 - 2025-05-03

### Features

- Centauri will now pass an `X-Forwarded-Host` header to upstreams,
  containing the original hostname that was requested by the client.
- If an upstream cannot be reached, Centauri will now respond with
  a basic error page instead of sending a 502 Bad Gateway response
  with no content. This response will also now have headers applied
  to it per the route configuration.
- Added support for exposing metrics for use with Prometheus or
  compatible systems. If the `METRICS_PORT` setting is configured,
  a separate HTTP server will be started on that port with metrics
  served at `/metrics`. Centauri currently exposes response count,
  broken down by route and HTTP status code, and the total count of
  TLS connections received, broken down by whether or not a cert
  was transmitted.

### Bug fixes

- The X-Forwarded-For header no longer incorrectly lists the client IP
  twice.

## 1.1.0 - 2025-05-02

### Changes

- `TAILSCALE_KEY` is no longer required when using the Tailscale frontend.
  If not specified, Tailscale will print a link to stdout to authorise the
  machine. This only needs to be performed once.

### Other changes

- Updated dependencies

## 1.0.1 - 2025-04-11

### Bug fixes

- Fixed rare crash when the config file is reloaded rapidly with a different
  number of routes. Thanks to @Greboid for the bug report.
  ([issue #159](https://github.com/csmith/centauri/issues/159))

## 1.0.0 - 2025-04-11

_No significant changes in this release, but it marks the point where Centauri
is considered stable. Any breaking changes in the future will result in a major
version bump._

### Other changes

- Updated dependencies

## 0.9.0 - 2025-02-26

### Features

- A "fallback" route can now be specified by adding the `fallback` directive
  to its configuration. If specified, any request that doesn't match other
  routes will be treated as though it matches the fallback route. In practice
  this will result in an invalid certificate being served to clients, but there
  are some niche caches where it's desirable.

## 0.8.2 - 2025-02-26

### Bug fixes

- Centauri should now correctly route requests received on non-standard ports.
  For real this time.

## 0.8.1 - 2025-02-26

### Bug fixes

- Centauri should now correctly route requests received on non-standard ports.
  Thanks to @ShaneMcC for the bug report.

## 0.8.0 - 2025-02-05

### Changes

- Changed the behaviour for obtaining OCSP staples:
  - Existing certificates with the must-staple extension will always have OCSP
    responses stapled to them, regardless of the `OCSP_STAPLING` env var
  - New certificates will continue to have the must-staple flag based on the
    `OCSP_STAPLING` env var
  - This ensures that when migrating between different values `OCSP_STAPLING`,
    existing certificates continue to work. Previously turning `OCSP_STAPLING`
    off would serve must-staple certificates without a staple.
  - To force any changes to take effect immediately, delete the `certs.json`
    file to force Centauri to re-request all certificates.

### Other changes

- Updated dependencies

## 0.7.0 - 2025-02-03

### Changes

- Centauri now defaults to not obtaining OCSP staples. This can be re-enabled
  using the `OCSP_STAPLING` env var. This ensures out-of-the-box compatibility
  with Let's Encrypt who will disable support for OCSP in May.

### Other changes

- Updated dependencies

## 0.6.2 - 2025-01-07

### Other changes

- Updated dependencies

## 0.6.1 - 2024-12-22

### Bug fixes

- Domain matching is now case-insensitive. Previously, if Centauri was
  configured to serve `example.com` it wouldn't handle requests for `EXAMPLE.com`
  even though they're canonically the same.
- Fixed "fast startup" still blocking on retrieving certificates. The initial
  update after the fast load is now ran in a separate goroutine, so the frontend
  can start serving traffic.

### Other changes

- Updated dependencies

## 0.6.0 - 2024-12-16

### Changes

- Added option to disable OCSP stapling entirely. Let's Encrypt
  [intend to stop their OCSP service](https://letsencrypt.org/2024/07/23/replacing-ocsp-with-crls.html)
  and other ACME providers are likely to follow as the CAB leans towards CRLs
  instead of mandating stapling.

### Other changes

- Updated dependencies

## 0.5.3 - 2024-05-07

### Bug fixes

- Fixed the wrong backend being served when a client reuses the same HTTP/2
  connection for a different host. This only happens if both hosts use the
  same SSL certificate (e.g. if wildcard is enabled), and the browser still
  has a connection open from the first host. Big thanks to @ShaneMcC for
  debugging this!
  ([issue #89](https://github.com/csmith/centauri/issues/89))

### Other changes

- Updated dependencies

## 0.5.2 - 2024-04-25

### Bug fixes

- Fixed Tailscale-User-Login and Tailscale-User-Name being swapped

## 0.5.1 - 2024-04-24

### Bug fixes

- Fixed X-Forwarded-Proto header not being set properly

## 0.5.0 - 2024-04-18

### Features

- When using the Tailscale frontend, Centauri will now add details about the
  authenticated user making the request in the following headers:
  - Tailscale-User-Login
  - Tailscale-User-Name
  - Tailscale-User-Profile-Pic

### Other changes

- If using Lego, Centauri will no longer attempt to register a user or obtain
  certificates if it can't write to the user-data file.
- Centauri will now drop the following headers if a client supplies them:
  - Tailscale-User-Login
  - Tailscale-User-Name
  - Tailscale-User-Profile-Pic
- Updated dependencies

## 0.4.2 - 2024-02-09

### Other changes

- Updated dependencies

## 0.4.1 - 2023-08-28

### Other changes

- Fixed issue with build process. No code changes. 

## 0.4.0 - 2023-08-28

### Features

- Upstreams may now specify multiple routes. For now, centauri will
  pick at random between them for each client request. This may change
  in the future.
  ([issue #26](https://github.com/csmith/centauri/issues/26))

### Other changes

- Fix Centauri always sending `X-Forwarded-Proto: https` even when the
  downstream connection was over `http` (e.g. when using the `tailscale`
  frontend).
- Tailscale updated to v1.48.1

## 0.3.0 - 2023-06-01

### Features

- When starting up or changing routes, Centauri will now immediately
  start serving routes with existing certificates if they are still valid.
  Once those routes are being served, it will start obtaining any new
  certificates as required.
- When multiple new routes are added, they will be served as soon as
  certificates are obtained. Previously, none were served until all
  routes had certificates.

### Other changes

- If Centauri can't obtain or update a certificate it will now do its
  best to continue working, and stop serving the route in question if
  it doesn't have a valid certificate.
- Lego updated to v4.12.0
- Tailscale updated to v1.42.0

## 0.2.0 - 2023-01-26 

### Features

- Centauri is now capable of generating self-signed certificates
  for routes, instead of obtaining them via ACME. This is controlled
  on a per-route basis by using the new `provider selfsigned` directive.
  ([issue #15](https://github.com/csmith/centauri/issues/15))
- Centauri can now listen directly on a Tailscale network instead
  of on public TCP ports. A new configuration option `frontend` has
  been added to allow selection of the frontend to use, as well as
  options for configuring the behaviour of the Tailscale frontend.

### Other changes

- Now requires Go 1.19 to build.
- Directives in the config file are now case-insensitive.
- If a route has multiple upstreams an error is now raised, instead of
  silently ignoring some of them.
- Lego updated to v4.9.1

## 0.1.0 - 2022-03-10

_Initial release._
