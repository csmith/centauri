# Frequently Asked Questions

## What headers does/doesn't Centauri pass to the upstream service?

Centauri will automatically set the following headers:

- `X-Forwarded-For` - to include the IP address of the client making the request
- `X-Forwarded-Proto` - to indicate the protocol of the downstream connection (http/https)
- `X-Forwarded-Host` - the original hostname the request was received for
- `Tailscale-User-Login` - username of the Tailscale user making the request, if applicable
- `Tailscale-User-Name` - display name of the Tailscale user making the request, if applicable
- `Tailscale-User-Profile-Pic` - profile picture of the Tailscale user making the request, if applicable

Centauri removes any client-supplied headers that upstreams might trust
to identify the client or the original request, before setting its own
values for the ones above. This includes any `X-Forwarded-*` or `Tailscale-*`
header, and others such as `X-Real-IP`, `Forwarded` and `CF-Connecting-IP`.
Headers with anything other than letters, digits and hyphens in their name
(such as `X_Real_IP` or `X.Real.IP`) are always removed, as some upstreams
treat them as equivalent to the same name with hyphens.
Requests to upgrade to `h2c` are passed on as ordinary requests, as requests
sent over an upgraded connection would bypass this.

On the Tailscale frontend, browser requests with unsafe methods (such as
`POST`) from other origins are rejected unless they come from one of the
[trusted origins](setup.md#tailscale_trusted_origins), so other sites can't
use the `Tailscale-User-*` headers to act as the user. Requests with safe
methods, including WebSocket handshakes, still carry the headers, so upstreams
that trust them should check the `Origin` of WebSocket connections themselves.

If the request comes from a [trusted downstream](setup.md#trusted_downstreams),
its `X-Forwarded-*` headers are passed on as described there.

## Can Centauri select upstreams based on {url,port,cookies,etc}?

No. Centauri currently performs all routing based on the requested hostname.
Additional methods may be added in the future, but Centauri will likely stick
to being simple and easy to understand vs becoming a swiss army knife.

## Can Centauri automatically route traffic to containers based on labels?

Not on its own. This is a deliberate design decision, in order to avoid exposing
a service with access to the docker daemon to the Internet. Instead, you can
use a tool such as [Dotege](https://github.com/csmith/dotege) that will
generate a config file for Centauri. See [the example](examples.md#docker-compose-dotege)
for more details.