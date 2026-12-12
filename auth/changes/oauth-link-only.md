### A realm can sign in through a provider without registering through it

New setting `oauth_create_accounts` (default `true`, today's behaviour). With `false`, a sign-in through an identity provider only links to and signs in an account that exists, one seeded or created by an operator. An identity no account holds is refused with `OAUTH_NO_ACCOUNT` instead of being registered. A staff or admin realm whose accounts are seeded sets it, so that anyone with an account at the provider cannot register. It is the auth model's `registration: federated`.
