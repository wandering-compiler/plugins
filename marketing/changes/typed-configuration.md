### Typed configuration

The settings say what a value must be (SDK v0.3): `brevo_base_url` is a URL,
`brevo_rps` an int of at least 1, and `send` an enum (mutations, queries, all,
off). `w17ctl secrets list --check` and `secrets fetch` refuse a value its type
refuses, and the binary refuses it at boot, naming the variable; `send` now
matches exactly (it was read case-insensitively). `requires_sdk` is now
v0.3.0-rc.3.
