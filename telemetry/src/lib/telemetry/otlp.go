package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/wandering-compiler/sdk/go/lib/httpheader"
)

// The environment [OptionsFromEnv] reads: the OpenTelemetry exporter
// contract, plus w17's own endpoint.
const (
	// EnvEndpoint is w17's own endpoint: an OTLP/HTTP base URL, or a
	// host:port (http://host:port; https with W17_OTEL_TLS on). The
	// exporter speaks OTLP/HTTP: point it at the collector's HTTP port
	// (4318), not its gRPC one.
	EnvEndpoint = "W17_OTEL_ENDPOINT"
	// EnvTLS makes a host:port EnvEndpoint https (on) or http (off, the
	// default).
	EnvTLS = "W17_OTEL_TLS"
	// The standard ones: OTEL_EXPORTER_OTLP_ENDPOINT (a base URL; the
	// signal paths /v1/traces and /v1/metrics are appended), the
	// per-signal OTEL_EXPORTER_OTLP_{TRACES,METRICS}_ENDPOINT (full URLs,
	// used as they are), OTEL_EXPORTER_OTLP_HEADERS and the per-signal
	// _HEADERS (k=v,k2=v2, values URL-encoded), OTEL_EXPORTER_OTLP_TIMEOUT
	// (ms), OTEL_EXPORTER_OTLP_COMPRESSION (gzip, the default here, or
	// none), OTEL_METRIC_EXPORT_INTERVAL (ms), and
	// OTEL_{TRACES,METRICS}_EXPORTER=none to switch a signal off.
	EnvOTLPEndpoint         = "OTEL_EXPORTER_OTLP_ENDPOINT"
	EnvOTLPTracesEndpoint   = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
	EnvOTLPMetricsEndpoint  = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"
	EnvOTLPHeaders          = "OTEL_EXPORTER_OTLP_HEADERS"
	EnvOTLPTracesHeaders    = "OTEL_EXPORTER_OTLP_TRACES_HEADERS"
	EnvOTLPMetricsHeaders   = "OTEL_EXPORTER_OTLP_METRICS_HEADERS"
	EnvOTLPTimeout          = "OTEL_EXPORTER_OTLP_TIMEOUT"
	EnvOTLPCompression      = "OTEL_EXPORTER_OTLP_COMPRESSION"
	EnvMetricExportInterval = "OTEL_METRIC_EXPORT_INTERVAL"
	EnvTracesExporter       = "OTEL_TRACES_EXPORTER"
	EnvMetricsExporter      = "OTEL_METRICS_EXPORTER"
)

// OptionsFromEnv are the Options the environment describes. A value that
// does not parse is logged and left at its default: telemetry settings
// never stop a binary from starting. Precedence, per signal: the
// per-signal URL, else OTEL_EXPORTER_OTLP_ENDPOINT, else W17_OTEL_ENDPOINT.
func OptionsFromEnv() Options { return optionsFromEnv(os.Getenv) }

func optionsFromEnv(getenv func(string) string) Options {
	var o Options
	base := strings.TrimSpace(getenv(EnvOTLPEndpoint))
	if base == "" {
		base = w17Endpoint(getenv)
	} else if !strings.Contains(base, "://") {
		// A host:port reads as w17's own (observx did the same).
		base = hostPortURL(base, getenv)
	}
	signal := func(full, path, exporter string) string {
		if strings.EqualFold(strings.TrimSpace(getenv(exporter)), "none") {
			return ""
		}
		if u := strings.TrimSpace(getenv(full)); u != "" {
			return u
		}
		if base == "" {
			return ""
		}
		return strings.TrimSuffix(base, "/") + path
	}
	o.TracesURL = signal(EnvOTLPTracesEndpoint, "/v1/traces", EnvTracesExporter)
	o.MetricsURL = signal(EnvOTLPMetricsEndpoint, "/v1/metrics", EnvMetricsExporter)
	o.Headers = parseHeaders(getenv(EnvOTLPHeaders))
	// The per-signal headers are merged over the common ones: both signals
	// go to one place here, so they share one set.
	for _, env := range []string{EnvOTLPTracesHeaders, EnvOTLPMetricsHeaders} {
		for k, v := range parseHeaders(getenv(env)) {
			if o.Headers == nil {
				o.Headers = map[string]string{}
			}
			o.Headers[k] = v
		}
	}
	o.Gzip = !strings.EqualFold(strings.TrimSpace(getenv(EnvOTLPCompression)), "none")
	o.Timeout = envMillis(getenv, EnvOTLPTimeout)
	o.Interval = envMillis(getenv, EnvMetricExportInterval)
	return o
}

func w17Endpoint(getenv func(string) string) string {
	v := strings.TrimSpace(getenv(EnvEndpoint))
	if v == "" || strings.Contains(v, "://") {
		return v
	}
	return hostPortURL(v, getenv)
}

func hostPortURL(hostPort string, getenv func(string) string) string {
	switch strings.ToLower(strings.TrimSpace(getenv(EnvTLS))) {
	case "on", "true", "1", "yes":
		return "https://" + hostPort
	}
	return "http://" + hostPort
}

// parseHeaders reads `k=v,k2=v2` with URL-encoded values (the OTel
// exporter contract).
func parseHeaders(v string) map[string]string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	out := map[string]string{}
	for _, part := range strings.Split(v, ",") {
		k, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		val = strings.TrimSpace(val)
		if dv, err := url.QueryUnescape(val); err == nil {
			val = dv
		}
		if k != "" {
			out[k] = val
		}
	}
	return out
}

func envMillis(getenv func(string) string, name string) time.Duration {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		log.Printf("telemetry: %s=%q is not a positive number of milliseconds; using the default", name, v) //nolint:gosec // G706: %q quotes the value.
		return 0
	}
	return time.Duration(n) * time.Millisecond
}

// post sends one OTLP/HTTP protobuf request, retrying a transport failure,
// a 429 and a 5xx with backoff (honouring Retry-After) up to MaxAttempts.
func (c *Exporter) post(ctx context.Context, target string, body []byte) error {
	payload := body
	encoding := ""
	if c.o.Gzip {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write(body)
		_ = zw.Close()
		payload, encoding = buf.Bytes(), "gzip"
	}
	backoff := 200 * time.Millisecond
	var last error
	for attempt := 1; attempt <= c.o.MaxAttempts; attempt++ {
		retryAfter, err := c.postOnce(ctx, target, payload, encoding)
		if err == nil {
			return nil
		}
		last = err
		if errors.Is(err, errPermanent) || ctx.Err() != nil || attempt == c.o.MaxAttempts {
			break
		}
		d := backoff
		if retryAfter > 0 {
			d = min(retryAfter, 30*time.Second)
		}
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		}
		backoff = min(2*backoff, 5*time.Second)
	}
	return last
}

func (c *Exporter) postOnce(ctx context.Context, target string, payload []byte, encoding string) (time.Duration, error) {
	rctx, cancel := context.WithTimeout(ctx, c.o.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return 0, errPermanent
	}
	req.Header.Set(httpheader.ContentType, "application/x-protobuf")
	if encoding != "" {
		req.Header.Set(httpheader.ContentEncoding, encoding)
	}
	for k, v := range c.o.Headers {
		req.Header.Set(k, v)
	}
	resp, err := c.o.Client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return 0, nil
	case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode == http.StatusBadGateway,
		resp.StatusCode == http.StatusServiceUnavailable, resp.StatusCode == http.StatusGatewayTimeout:
		var ra time.Duration
		if s, err := strconv.Atoi(resp.Header.Get(httpheader.RetryAfter)); err == nil && s > 0 {
			ra = time.Duration(s) * time.Second
		}
		return ra, fmt.Errorf("telemetry: %s answered %d", target, resp.StatusCode)
	}
	return 0, errPermanent
}
