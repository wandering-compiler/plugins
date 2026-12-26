### The realm's auth model is enforced at run time

A domain that declares its `auth_model` gets it enforced by the plugin, for calls from its own code too. A `closed` or `federated` realm refuses `SignUp` and `ConfirmSignUp`, and creates no account through an identity provider, whatever `oauth_create_accounts` says. An account an operator creates (`admin_accounts`) is still allowed. An `mcp_only` realm refuses `CreateApiToken`: its MCP clients sign in through OAuth. A realm with `machine_accounts: none` also refuses `CreateApiToken`, `CreateBot` and `IssueBotToken`. The model comes from codegen in the generated `w17_auth_model` setting, which a host cannot set. A domain without a declaration behaves as before.

`plugin.yaml` now lists the plugin's methods by rule (`auth_methods`), and codegen reads the auth model's checks from it. The plugin now needs the w17 0.4 line (`requires_w17: ">=0.4"`).
