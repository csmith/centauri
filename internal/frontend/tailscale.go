//go:build !notailscale

package frontend

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/http"

	"chameth.com/x/tailscale"
	"tailscale.com/client/local"
	"tailscale.com/tsnet"
)

// NewTailscale creates the tailscale frontend, which joins a tailnet and listens for requests from it.
func NewTailscale(options TailscaleOptions) (Frontend, error) {
	return &tailscaleFrontend{options: options}, nil
}

type tailscaleFrontend struct {
	options     TailscaleOptions
	tlsServer   *Server
	plainServer *Server
	tailscale   *tsnet.Server
}

func (t *tailscaleFrontend) Serve(ctx *Context) error {
	if t.options.Mode != "http" && t.options.Mode != "https" {
		return fmt.Errorf("unknown value for tailscale mode: %v (accepted: http, https)", t.options.Mode)
	}

	proxyHandler, err := protectCrossOrigin(ctx.createProxy(), t.options.TrustedOrigins)
	if err != nil {
		return err
	}

	t.tailscale = tailscale.NewServer(
		t.options.Hostname,
		t.options.Dir,
		t.options.AuthKey,
		tailscale.WithLogger(slog.Default().With("frontend", "tailscale")),
	)

	lc, err := t.tailscale.LocalClient()
	if err != nil {
		return err
	}
	ctx.Rewriter.AddDecorator(&tailscaleHeaderDecorator{localClient: lc})

	if t.options.Mode == "http" {
		slog.Info(
			"Starting tailscale server",
			"hostname", t.options.Hostname,
			"protocol", "http",
			"frontend", "tailscale",
		)

		if err := t.startHttpServer(ctx, proxyHandler); err != nil {
			return err
		}
	} else {
		slog.Info(
			"Starting tailscale server",
			"hostname", t.options.Hostname,
			"protocol", "https",
			"frontend", "tailscale",
		)

		if err := t.startHttpServer(ctx, ctx.createRedirector()); err != nil {
			return err
		}

		if err := t.startHttpsServer(ctx, proxyHandler); err != nil {
			return err
		}
	}

	return nil
}

func (t *tailscaleFrontend) Stop(ctx context.Context) {
	if t.plainServer != nil {
		t.plainServer.Stop(ctx)
	}
	if t.tlsServer != nil {
		t.tlsServer.Stop(ctx)
	}
	_ = t.tailscale.Close()
}

func (t *tailscaleFrontend) UsesCertificates() bool {
	return t.options.Mode == "https"
}

func (t *tailscaleFrontend) startHttpServer(ctx *Context, handler http.Handler) error {
	listener, err := t.tailscale.Listen("tcp", ":80")
	if err != nil {
		return err
	}

	t.plainServer = NewServer(handler, ctx.ErrChan, ctx.IdleTimeout)
	go t.plainServer.Start(listener)
	return nil
}

func (t *tailscaleFrontend) startHttpsServer(ctx *Context, handler http.Handler) error {
	tlsListener, err := t.tailscale.Listen("tcp", ":443")
	if err != nil {
		return err
	}

	t.tlsServer = NewServer(handler, ctx.ErrChan, ctx.IdleTimeout)
	go t.tlsServer.Start(tls.NewListener(tlsListener, ctx.createTLSConfig()))
	return nil
}

// protectCrossOrigin rejects cross-origin requests with unsafe methods from browsers, except from
// the trusted origins. Requests from the user's device carry their identity whichever page made
// them, so this stops other sites acting as the user.
func protectCrossOrigin(handler http.Handler, trustedOrigins []string) (http.Handler, error) {
	protection := http.NewCrossOriginProtection()
	for _, origin := range trustedOrigins {
		if err := protection.AddTrustedOrigin(origin); err != nil {
			return nil, fmt.Errorf("invalid tailscale trusted origin: %w", err)
		}
	}
	return protection.Handler(handler), nil
}

type tailscaleHeaderDecorator struct {
	localClient *local.Client
}

func (t *tailscaleHeaderDecorator) Decorate(_, out *http.Request) {
	res, err := t.localClient.WhoIs(out.Context(), out.RemoteAddr)
	if err != nil {
		slog.Warn(
			"Unable to get tailscale client info; not passing headers to upstream",
			"error", err,
			"frontend", "tailscale",
		)
		return
	}

	out.Header.Set("Tailscale-User-Login", res.UserProfile.LoginName)
	out.Header.Set("Tailscale-User-Name", res.UserProfile.DisplayName)
	out.Header.Set("Tailscale-User-Profile-Pic", res.UserProfile.ProfilePicURL)
}
