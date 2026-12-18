// Package marketing is the plugin's root package — the entry point
// RegisterPlugin(*gen.EnvConfig, gen.HandlerRegistry, gen.ClientSet) the
// bundle invokes once per activation.
//
// The plugin mostly consumes: the domain's system events (its exporter,
// plugin.yaml exporters) and the auth plugin's account events (subscriptions)
// reach it through its registry, and it hands them to the marketing tool
// its features enable. It serves one thing, with brevo_webhook: the tool's
// webhook back into the project (MarketingService).
package marketing

import (
	"github.com/wandering-compiler/plugins/marketing/gen"
	"github.com/wandering-compiler/plugins/marketing/handlers"
)

// RegisterPlugin registers the consumers of the features this activation
// enables. With none, the plugin does nothing.
func RegisterPlugin(cfg *gen.EnvConfig, registry gen.HandlerRegistry, clients gen.ClientSet) error {
	if cfg == nil {
		cfg = &gen.EnvConfig{}
	}
	return handlers.Register(cfg, registry, clients)
}
