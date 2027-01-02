# Setup and configuration

Centauri is packaged as a docker container, with the latest stable
version at `ghcr.io/csmith/centauri:latest`.

You can also use specific major, minor or patch versions
such as `:1.1.0` or `:1.1`. The `:dev` tag follows the master
branch (and is not recommended for use in production).

Centauri's behaviour is configured using environment variables, while its
routing table is read from a file.

## Data persistence

Centauri stores certificates, ACME client details, and tailscale network
details on disk. These need to be persisted across runs (e.g. by mounting a
volume into the Docker container).

You can configure the individual paths to these files using the settings:
    - [`CERTIFICATES_STORE`](#certificate_store),
    - [`USER_DATA`](#user_data), and
    - [`TAILSCALE_DIR`](#tailscale_dir)

When using Docker, these default to paths under `/data/`, so you can simply
mount a volume there to persist all of Centauri's data. Centauri runs as
UID `65532`; if you are bind mounting a folder you will need to `chown` or
`chmod` it appropriately so Centauri can write. If you mount a Docker volume
at `/data` it should inherit these automatically.

## Simple example using docker-compose

Here's a minimal example that runs Centauri with a single service behind it.
[More detailed examples are available](examples.md).

```yaml
services:
  centauri:
    image: "ghcr.io/csmith/centauri"
    restart: "always"
    ports:
      - "80:8080"
      - "443:8443"
    volumes:
      - "data:/data"
    configs:
      - "centauri.conf"
    environment:
      ACME_EMAIL: "you@example.com"

      # Centauri uses DNS challenges to prove domain ownership. See the Lego docs for all available
      # providers and their configuration: https://go-acme.github.io/lego/dns/
      DNS_PROVIDER: "httpreq"
      HTTPREQ_ENDPOINT: "https://api.mydnsprovider.example.com/httpreq"
      HTTPREQ_USERNAME: "dns@example.com"
      HTTPREQ_PASSWORD: "myp@ssw0rd"

  # A container that will be proxied by Centauri. As the containers are on the same network (docker
  # compose creates a "default" network) we can refer to this container just as "mycontainer" in the
  # Centauri config.
  mycontainer:
    image: "nginx"
    restart: "always"

  volumes:
    data:

  configs:
    centauri.conf:
      content: |
        route subdomain.example.com
          upstream mycontainer:80
```

## General configuration options

### `CONFIG_SOURCE`

- **Default**: `file`
- **Options**: `file`, `network`

The source to read the route configuration from.

The `file` source reads configuration from a local file (see [`CONFIG`](#config)).

The `network` source connects to a remote server and receives configuration updates over TCP.
When using `network`, you must also specify [`CONFIG_NETWORK_ADDRESS`](#config_network_address).

### `CONFIG`

- **Default (CLI)**: `centauri.conf`
- **Default (Docker)**: `/centauri.conf`

The path to read the [route configuration](routes.md) from when using the `file` config source.

If the value is not absolute, it is treated as relative to the current working
directory.

### `CONFIG_NETWORK_ADDRESS`

- **Default**: -

The address (ip:port) to connect to for network-based configuration, when using the `network`
config source. The server must implement Centauri's [network config protocol](network-config.md).
Configuration updates are applied automatically as they are received from the server.

Example: `192.168.1.100:9000`

### `FRONTEND`

- **Default**: `tcp`
- **Options**: `tcp`, `tailscale` 

Centauri can either serve traffic over the internet (tcp) or privately
over tailscale.

Each frontend has several additional options:
[TCP options](#tcp-options) and [Tailscale options](#tailscale-options).

### `CERTIFICATE_STORE_TYPE`

- **Default**: `json`
- **Options**: `json`, `redis`

The type of store to save certificates in.

The default `json` store writes all certificates to a single file, and only
allows a single Centauri instance to use them. It is configured using the
[`CERTIFICATE_STORE`](#certificate_store) option.

The `redis` store saves certificates to a Redis server, allowing multiple
Centauri instances to share a single set of certificates. Instances
co-ordinate obtaining and renewing certificates using distributed locks. It
has several additional [options](#redis-certificate-store-options).

### `CERTIFICATE_STORE`

- **Default (CLI)**: `certs.json`
- **Default (Docker)**: `/data/certs.json`

The location of the certificate store, when using the `json`
[certificate store type](#certificate_store_type).

This should be persisted across runs of Centauri (i.e., within a docker
volume, or otherwise mounted in.) Centauri must be able to write to the
directory containing it, as the file is replaced rather than edited in place.
When running in a container, mount the directory rather than the file itself.

If the value is not absolute, it is treated as relative to the current working
directory.

### `CERTIFICATE_PROVIDERS`

- **Default**: `lego selfsigned`
- **Options**: `lego`, `selfsigned`, any name defined in
  [`ACME_PROVIDERS`](#acme_providers), or multiple separated by spaces or `+`

An ordered list of providers to use to obtain certificates; the first that's
configured is used. Individual routes may request a specific provider in their
[config](routes.md#provider).

Providers joined with `+` are used together, in order of preference:

```env
CERTIFICATE_PROVIDERS: "pq+lego selfsigned"
```

Routes then have a certificate from each of them, and each client is served the
first one that it supports, or the last one if it doesn't support any. This
allows, for example, using post-quantum certificates without breaking older
clients. If one of the certificates can't be obtained, the others are still
used.

The default configuration will use lego to obtain ACME certificates if a
[DNS provider](#dns_provider) is configured; otherwise it falls back to self-signed
certificates. If the ACME server can't be reached when Centauri starts, it will
keep retrying in the background. Existing certificates will continue to be
served in the meantime, but new certificates won't be obtained until it
succeeds.

### `WILDCARD_DOMAINS`

- **Default**: -

A space separated list of domains that should use a
[wildcard certificate](wildcards.md)

### `OCSP_STAPLING`

- **Default**: `false`
- **Options**: `true`, `false`

If enabled, certificates will be requested with the "must-staple"
extension.

Regardless of this setting, any existing certificates with "must-staple"
will be stapled properly. To force all certificates to be re-obtained
with the new setting, delete the [`CERTIFICATE_STORE`](#certificate_store) file.

!!! note

    [Let's Encrypt have shut down their OCSP service](https://letsencrypt.org/2024/07/23/replacing-ocsp-with-crls/).
    Requests for new certificates from Let's Encrypt with this setting enabled will fail.
    If you wish to use OCSP stapling you will need to configure an alternative ACME provider.
    
### `METRICS_PORT`

- **Default**: -

If specified, Centauri will expose a HTTP server on the given port, which
will only respond to `/metrics` with Prometheus-style [metrics](metrics.md).

### `LOG_LEVEL`

- **Default**: `INFO`
- **Options**: `DEBUG`, `INFO`, `WARN`, `ERROR`

Configures the amount of detail Centauri should output.

### `LOG_FORMAT`

- **Default**: `TEXT`
- **Options**: `TEXT`, `JSON`

Configures the output format for Centauri's logs.

### `TRUSTED_DOWNSTREAMS`

- **Default**: -

A comma-separated list of CIDR ranges to trust headers starting with `X-Forwarded-`
(such as `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Port`) from. When a
request comes from a trusted downstream, these headers are passed on to the upstream,
and the current connection's IP is appended to `X-Forwarded-For`. When a request comes
from an untrusted source, they are all removed, and `X-Forwarded-For`, `X-Forwarded-Host`
and `X-Forwarded-Proto` are set based on the current connection.

Only list the addresses of the proxies in front of Centauri, e.g. `10.0.0.5/32`.
Any client in a trusted range can set these headers to whatever it likes.

When running under Docker, some connections are relayed by Docker's userland
proxy and appear to come from the network's gateway (e.g. `172.18.0.1`). This
includes IPv6 connections to a published port when the container network has
no IPv6, connections from the host's loopback, and all connections on Docker
Desktop. Don't trust a range that includes the gateway, or those clients will
be trusted too.

### `IDLE_TIMEOUT`

- **Default**: `90s`

The maximum length of time to keep an idle keep-alive connection open
between requests. This applies to all of Centauri's HTTP servers, and does
not limit how long an individual request can take. Set to `0` to keep idle
connections open indefinitely.

### `VALIDATE`

- **Default**: `false`
- **Options**: `true`, `false`

If enabled, Centauri will validate the configuration file and exit without
starting the server. This is useful for checking configuration syntax before
deploying changes.

### `DEBUG_CPU_PROFILE`

- **Default**: -

If set, Centauri will write a CPU profile to the given file. This may
impact performance and shouldn't be used on production deployments.

## TCP options

When using the `tcp` frontend, the following options are available:

### `HTTP_PORT`

- **Default**: `8080`

The port to listen on for plain-text HTTP connections. Centauri will
automatically redirect any request on this port to HTTPS.

### `HTTPS_PORT`

- **Default**: `8443`

The port to listen on for HTTPS connections. Requests to this port will
be routed according to the [route configuration](routes.md), and will
be served certificates appropriately.

## Tailscale options

When using the `tailscale` frontend, the following options are available:

### `TAILSCALE_HOSTNAME`

- **Default**: `centauri`

The hostname to use on the Tailscale network.

### `TAILSCALE_KEY`

- **Default**: -

The key to use to register on the Tailscale network. If not specified,
interactive authentication will be required; check the logs for a link.

### `TAILSCALE_MODE`

- **Default**: `http`
- **Options**: `http`, `https`

How to serve traffic on Tailscale. By default, traffic will be served
over plain HTTP with no certificates (as the connection over Tailscale
will be encrypted anyway). If set to `https`, Centauri will obtain
certificates as normal and accept HTTPS traffic over tailscale.

### `TAILSCALE_DIR`

- **Default (CLI)**: -
- **Default (Docker)**: `/data/tailscale`

The directory to store Tailscale's state in. This is required to reconnect
to the tailnet when Centauri is restarted (unless you provide a reusable
[key](#tailscale_key)).

If not specified, Tailscale will create a dir under the user config directory.

### `TAILSCALE_TRUSTED_ORIGINS`

- **Default**: -

A space-separated list of origins, such as `https://app.example.ts.net`, whose
pages may make cross-origin requests to Centauri's Tailscale frontend.

Centauri passes the Tailscale user's identity to upstreams on every request
from their device, whichever page made it. To stop other sites acting as the
user, the Tailscale frontend rejects requests with unsafe methods (such as
`POST`) that the browser marks as coming from another origin. List an origin
here if one of your services needs to make such requests to another.

## Redis certificate store options

When using the `redis` certificate store, the following options are used:

### `REDIS_ADDRESS`

- **Default**: `localhost:6379`

The address (host:port) of the Redis server to store certificates in.

### `REDIS_USERNAME`

- **Default**: -

The username to authenticate to the Redis server with (for servers using
ACLs).

### `REDIS_PASSWORD`

- **Default**: -

The password to authenticate to the Redis server with.

### `REDIS_DB`

- **Default**: `0`

The Redis database number to store certificates in.

### `REDIS_KEY_PREFIX`

- **Default**: `centauri`

The prefix to use for keys stored in Redis. This can be changed to store
certificates for multiple independent Centauri deployments in a single Redis
server.

### `REDIS_TLS`

- **Default**: `false`
- **Options**: `true`, `false`

If enabled, Centauri will connect to the Redis server over TLS. This is
required by most hosted Redis providers.

## Lego options

For the lego certificate provider, the following options are used:

### `USER_DATA`

- **Default (CLI)**: `user.pem`
- **Default (Docker)**: `/data/user.pem`

Path to the file to store ACME user data.

This should be persisted across runs of Centauri (i.e., within a docker
volume, or otherwise mounted in.) Centauri must be able to write to the
directory containing it, as the file is replaced rather than edited in place.
When running in a container, mount the directory rather than the file itself.

If the value is not absolute, it is treated as relative to the current working
directory.

### `DNS_PROVIDER`

- **Default**: -

The name of the DNS provider to use for ACME DNS-01 challenges.
Must be one of the providers [supported by Lego](https://go-acme.github.io/lego/dns/).

Any configuration or credentials for the provider will need to be
specified in additional environment variables, according to the Lego docs.

For example to configure Centauri to use the [`httpreq`](https://go-acme.github.io/lego/dns/httpreq/) provider:

```env
DNS_PROVIDER: httpreq
HTTPREQ_ENDPOINT: https://httpreq.example.com/
HTTPREQ_USERNAME: dade
HTTPREQ_PASSWORD: h4ck_7h3_p14n37
```

### `ACME_PROVIDERS`

- **Default**: -

A semicolon-delimited list of ACME providers, for using several ACME servers
or different settings for the same one. Each provider is a space-delimited list
of `key=value` pairs:

```env
ACME_PROVIDERS: "name=le email=you@example.com; name=other directory=https://acme.example.net/directory profile=short key-type=mldsa44"
CERTIFICATE_PROVIDERS: "le"
```

Each provider must have a `name`, which is used to refer to it in
[`CERTIFICATE_PROVIDERS`](#certificate_providers) and a route's
[`provider`](routes.md#provider). The other keys are the names of the settings
below without the `ACME_` prefix, in lowercase and with hyphens:

- `directory`, `profile`, `key-type`, `overall-request-limit` and `obtain-interval`
- `email`, `account-key-type`, `external-kid` and `external-hmac`

Any that are left out have the same default as the setting. These settings can't
be used on their own when `ACME_PROVIDERS` is set; the rest apply to every
provider. There's no `lego` provider unless one is given that name, so
`CERTIFICATE_PROVIDERS` usually needs to be changed too.

The ACME user data for the provider called `lego` is stored in
[`USER_DATA`](#user_data). Other providers have their name added to the
filename, e.g. `user-le.pem`.

### `ACME_EMAIL`

- **Default**: -

The e-mail address to use when registering with the ACME provider.

### `ACME_DIRECTORY`

- **Default**: `https://acme-v02.api.letsencrypt.org/directory`

The URL of the ACME directory to obtain certificates from.

For testing, change to the Let's Encrypt staging environment,
which has more generous rate limits: `https://acme-staging-v02.api.letsencrypt.org/directory`.

If this is changed, existing certificates are replaced with ones from the new
directory. Centauri instances sharing a Redis certificate store must use the
same directory, or they will keep replacing each other's certificates.

### `ACME_DISABLE_PROPAGATION_CHECK`

- **Default**: `false`
- **Options**: `true`, `false`

If set, stops the ACME client from checking that its DNS records
have propagated before requesting a certificate. This might be useful
if your local DNS setup doesn't reflect how the ACME server will see it.

### `ACME_PROPAGATION_DELAY`

- **Default**: `10s`

The length of time to wait to allow DNS propagation if
`ACME_DISABLE_PROPAGATION_CHECK` is enabled. Has no effect otherwise.

### `ACME_OVERALL_REQUEST_LIMIT`

- **Default**: `18`

The maximum number of requests that should be sent to the ACME server
per second. Should be set to slightly less than the provider's rate
limit. Let's Encrypt has a rate limit of 20rps.

### `ACME_OBTAIN_INTERVAL`

- **Default**: `0` (disabled)

The minimum duration between certificate issuance requests. Useful for
staying under request quotas imposed by ACME servers. Set to `0` to
disable rate limiting on issuance. Note that OCSP staple refreshes
and ARI updates are not affected by this setting.

### `ACME_OVERALL_TIMEOUT`

- **Default**: `10m`

The maximum length of time to allow for ACME operations. Prevents
Centauri waiting for arbitrarily long periods if providers send a
large `Retry-After` header.

### `ACME_RESOLVERS`

- **Default**: -

A comma-separated list of DNS resolvers to use, in host:port format.
If not set the system resolvers will be used.

### `ACME_PROFILE`

- **Default**: -

The profile to use when requesting a certificate. The valid options depend
on the ACME server being used. See, e.g., 
[the documentation for Let's Encrypt](https://letsencrypt.org/docs/profiles/).

### `ACME_KEY_TYPE`

- **Default**: `EC384`

The type of key to use for certificates obtained from the ACME server:
`EC256`, `EC384`, `RSA2048`, `RSA3072`, `RSA4096`, `RSA8192`, `MLDSA44`,
`MLDSA65` or `MLDSA87`. Changing it applies to each certificate when it's
next renewed. Some ACME profiles only accept particular key types.

### `ACME_ACCOUNT_KEY_TYPE`

- **Default**: `EC384`

The type of key to use for the ACME account, from the same options as
`ACME_KEY_TYPE`. If an existing account has a different type of key,
Centauri changes it using ACME key rollover; if that fails, the existing
key is kept.

### `ACME_EXTERNAL_KID`

- **Default**: -

The key ID to use when registering an ACME account using external account
binding. If set, `ACME_EXTERNAL_HMAC` must also be provided.

### `ACME_EXTERNAL_HMAC`

- **Default**: -

The url-safe-base64 encoded HMAC key to use when registering an ACME account
using external account binding. If set, `ACME_EXTERNAL_KID` must also be
provided.
