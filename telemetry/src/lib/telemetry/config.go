package telemetry

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Settings are the plugin's env (plugin.yaml `env`, read from
// <DOMAIN>_TELEMETRY_<NAME>), as RegisterPlugin hands them over. Empty
// strings mean "not set".
type Settings struct {
	// Endpoint is an OTLP/HTTP base URL or a host:port (https with TLS).
	// Empty: the standard OTEL_EXPORTER_OTLP_* variables, then
	// W17_OTEL_ENDPOINT / W17_OTEL_TLS, as the SDK's consumer read them.
	Endpoint string
	TLS      bool
	// Headers is `k=v,k2=v2` (values URL-encoded), laid over the standard
	// OTEL_EXPORTER_OTLP_HEADERS.
	Headers string
	// Interval, Timeout: Go durations ("60s"); empty keeps the standard
	// variable or the default.
	Interval, Timeout string
	// Compression is gzip or none; empty keeps OTEL_EXPORTER_OTLP_COMPRESSION
	// (gzip by default).
	Compression string
	// SampleThreshold is root calls per second per gateway instance; 0:
	// never sampled automatically.
	SampleThreshold int
	// SampleRatio is a fixed probability in [0, 1]; empty: automatic.
	SampleRatio string
	// SlowThreshold, Hold: Go durations; empty: the defaults (1s, 5s).
	SlowThreshold, Hold string
}

// OptionsOf are the Options the settings and the environment describe: the
// environment's (OptionsFromEnv) with the settings laid over them. A value
// that does not parse is an error: the bundle does not boot on a setting it
// would silently ignore.
func OptionsOf(s Settings) (Options, error) { return optionsOf(s, os.Getenv) }

func optionsOf(s Settings, getenv func(string) string) (Options, error) {
	o := optionsFromEnv(getenv)
	if ep := strings.TrimSpace(s.Endpoint); ep != "" {
		base := ep
		if !strings.Contains(ep, "://") {
			scheme := "http://"
			if s.TLS {
				scheme = "https://"
			}
			base = scheme + ep
		}
		base = strings.TrimSuffix(base, "/")
		// The plugin's endpoint names both signals; OTEL_*_EXPORTER=none
		// still turns one off.
		if !strings.EqualFold(strings.TrimSpace(getenv(EnvTracesExporter)), "none") {
			o.TracesURL = base + "/v1/traces"
		}
		if !strings.EqualFold(strings.TrimSpace(getenv(EnvMetricsExporter)), "none") {
			o.MetricsURL = base + "/v1/metrics"
		}
	}
	for k, v := range parseHeaders(s.Headers) {
		if o.Headers == nil {
			o.Headers = map[string]string{}
		}
		o.Headers[k] = v
	}
	var err error
	if o.Interval, err = duration("interval", s.Interval, o.Interval); err != nil {
		return Options{}, err
	}
	if o.Timeout, err = duration("timeout", s.Timeout, o.Timeout); err != nil {
		return Options{}, err
	}
	switch strings.ToLower(strings.TrimSpace(s.Compression)) {
	case "":
	case "gzip":
		o.Gzip = true
	case "none":
		o.Gzip = false
	default:
		return Options{}, fmt.Errorf("telemetry plugin: compression %q: want gzip or none (<DOMAIN>_TELEMETRY_COMPRESSION)", s.Compression)
	}
	if s.SampleThreshold < 0 {
		return Options{}, fmt.Errorf("telemetry plugin: sample_threshold %d is negative (<DOMAIN>_TELEMETRY_SAMPLE_THRESHOLD; 0 never samples)", s.SampleThreshold)
	}
	o.Sampling.Threshold = float64(s.SampleThreshold)
	if r := strings.TrimSpace(s.SampleRatio); r != "" {
		v, err := strconv.ParseFloat(r, 64)
		if err != nil || v < 0 || v > 1 {
			return Options{}, fmt.Errorf("telemetry plugin: sample_ratio %q: want a probability from 0 to 1, or empty for the automatic one (<DOMAIN>_TELEMETRY_SAMPLE_RATIO)", s.SampleRatio)
		}
		o.Sampling.Ratio, o.Sampling.RatioSet = v, true
	}
	if o.Sampling.Slow, err = duration("slow_threshold", s.SlowThreshold, 0); err != nil {
		return Options{}, err
	}
	if o.Sampling.Hold, err = duration("hold", s.Hold, 0); err != nil {
		return Options{}, err
	}
	return o, nil
}

// duration parses a setting's Go duration; empty keeps def.
func duration(name, v string, def time.Duration) (time.Duration, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("telemetry plugin: %s %q: want a positive Go duration such as 1s or 250ms (<DOMAIN>_TELEMETRY_%s)", name, v, strings.ToUpper(name))
	}
	return d, nil
}
