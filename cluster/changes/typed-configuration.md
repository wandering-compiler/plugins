### Typed configuration

The settings say what a value must be (platform 1.22, SDK v0.3):
`client_cert_path` and `client_key_path` are file paths, and
`dial_timeout_seconds` an int in seconds, at least 0. `w17ctl secrets list
--check` and `secrets fetch` refuse a value its type refuses, and the binary
refuses it at boot, naming the variable. Needs the w17 0.3 codegen
(`requires_w17 >=1.22`).
