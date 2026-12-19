### Typed configuration

The settings say what a value must be (platform 1.22, SDK v0.3):
`password_hash_algo`, `two_factor_policy`, `two_factor_scope`,
`email_proof_required` and `email_aliases` are enums of the values the plugin
accepts, `delivery_recipient` an age recipient, `oauth_redirect_hosts` a list
of hosts, `oauth_resources` a list of URLs, `oauth_code_redirect`,
`oauth_redirect_base` and `account_setup_url` (with its `{token}`) URLs, and
every `*_seconds`, `*_hours` and `*_days` setting an int in that unit
(`api_token_max_ttl_hours` at least 0). `w17ctl secrets list --check` and
`secrets fetch` refuse a value its type refuses, and the binary refuses it at
boot, naming the variable. The values were refused before too, later and by
the plugin; enums now match exactly (`email_proof_required` was read
case-insensitively). Needs the w17 0.3 codegen (`requires_w17 >=1.22`).
