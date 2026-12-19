### Typed configuration (needs the w17 0.3 SDK)

The settings say what a value must be (platform 1.22, SDK v0.3): `provider`
is an enum (`azure_openai`), `endpoint` a URL, and `text_filter_timeout_seconds`
and `request_timeout_seconds` ints in seconds. `w17ctl secrets list --check`
and `secrets fetch` refuse a value its type refuses, and the binary refuses it
at boot, naming the variable; `provider` now matches exactly (it was read
case-insensitively). The plugin now needs the w17 0.3 SDK and codegen
(`requires_sdk v0.3.0-rc.3`, `requires_w17 >=1.22`).
