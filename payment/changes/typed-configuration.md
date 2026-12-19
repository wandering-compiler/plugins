### Typed configuration

The settings say what a value must be (platform 1.22, SDK v0.3):
`payment_provider` is an enum (`stripe`), `provider_api_base` a URL and
`default_currency` an ISO 4217 code. `w17ctl secrets list --check` and
`secrets fetch` refuse a value its type refuses, and the binary refuses it at
boot, naming the variable; `payment_provider` now matches exactly (it was read
case-insensitively). Needs the w17 0.3 codegen (`requires_w17 >=1.22`).
