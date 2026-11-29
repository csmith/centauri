package config

import (
	"context"

	"chameth.com/centauri/v2/internal/proxy"
)

// RouteUpdater is used by sources to install a new set of routes. It has the same signature as
// proxy.Manager.SetRoutes.
type RouteUpdater func(ctx context.Context, routes []*proxy.Route, fallback *proxy.Route) error
