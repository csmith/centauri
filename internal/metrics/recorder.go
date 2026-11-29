package metrics

import (
	"crypto/tls"
	"log/slog"
	"net/http"
	"strconv"

	"chameth.com/centauri/v2/internal/proxy"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Recorder provides methods to track metrics for requests
type Recorder struct {
	registry        *prometheus.Registry
	helloCounter    *prometheus.CounterVec
	responseCounter *prometheus.CounterVec
	blockedUpstream *prometheus.CounterVec
}

// NewRecorder creates a new Recorder. Responses are attributed to the route in the
// proxy.Decision attached to their request.
func NewRecorder() *Recorder {
	r := &Recorder{
		registry: prometheus.NewRegistry(),

		helloCounter: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "centauri_tls_hello_total",
				Help: "The total number of TLS client hellos processed",
			},
			[]string{"known"},
		),

		responseCounter: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "centauri_response_total",
				Help: "The total number of HTTP responses sent to clients",
			},
			[]string{"route", "status"},
		),

		blockedUpstream: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "centauri_upstream_blocked_total",
				Help: "The total number of requests or connections to upstreams that were refused",
			},
			[]string{"reason"},
		),
	}
	for _, reason := range []proxy.BlockReason{proxy.BlockedDial, proxy.BlockedTarget, proxy.BlockedUnsanitised} {
		r.blockedUpstream.WithLabelValues(string(reason))
	}
	r.registerMetrics()
	return r
}

// registerMetrics registers the various metrics we will record with the prometheus registry
func (r *Recorder) registerMetrics() {
	// Centauri-specific metrics
	if err := r.registry.Register(r.helloCounter); err != nil {
		slog.Error("Failed to register hello counter", "error", err)
	}

	if err := r.registry.Register(r.responseCounter); err != nil {
		slog.Error("Failed to register response counter", "error", err)
	}

	if err := r.registry.Register(r.blockedUpstream); err != nil {
		slog.Error("Failed to register blocked upstream counter", "error", err)
	}

	// Prometheus-supplied general process metrics
	if err := r.registry.Register(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{})); err != nil {
		slog.Error("Failed to register process collector", "error", err)
	}

	if err := r.registry.Register(collectors.NewGoCollector()); err != nil {
		slog.Error("Failed to register go collector", "error", err)
	}
}

// Handler returns a HTTP handler that will provide prometheus metrics.
func (r *Recorder) Handler() http.Handler {
	return promhttp.InstrumentMetricHandler(r.registry, promhttp.HandlerFor(r.registry, promhttp.HandlerOpts{}))
}

// TrackBadGateway wraps the ErrorHandler field of httputil.ReverseProxy,
// recording a response with an implied 502 status code. Requests cancelled by the client aren't
// recorded, as no response reaches it.
func (r *Recorder) TrackBadGateway(
	fn func(http.ResponseWriter, *http.Request, error),
) func(http.ResponseWriter, *http.Request, error) {
	return func(writer http.ResponseWriter, req *http.Request, err error) {
		if route := proxy.DecisionFromContext(req.Context()).Route(); route != nil && !proxy.ClientCancelled(req) {
			r.responseCounter.With(prometheus.Labels{
				"route":  route.Domains[0],
				"status": "502",
			}).Inc()
		}

		fn(writer, req, err)
	}
}

// TrackResponse wraps the ModifyResponse field of httputil.ReverseProxy,
// recording the response and its HTTP status code.
func (r *Recorder) TrackResponse(fn func(*http.Response) error) func(*http.Response) error {
	return func(resp *http.Response) error {
		if route := proxy.DecisionFromContext(resp.Request.Context()).Route(); route != nil {
			r.responseCounter.With(prometheus.Labels{
				"route":  route.Domains[0],
				"status": strconv.Itoa(resp.StatusCode),
			}).Inc()
		}

		return fn(resp)
	}
}

// TrackBlockedUpstream records a request or connection to an upstream being refused.
func (r *Recorder) TrackBlockedUpstream(reason proxy.BlockReason) {
	r.blockedUpstream.WithLabelValues(string(reason)).Inc()
}

// TrackHello wraps the GetCertificate field of tls.Config, recording whether
// or not a certificate was returned.
func (r *Recorder) TrackHello(
	fn func(*tls.ClientHelloInfo) (*tls.Certificate, error),
) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		cert, err := fn(hello)

		r.helloCounter.With(prometheus.Labels{
			"known": strconv.FormatBool(cert != nil),
		}).Inc()

		return cert, err
	}
}
