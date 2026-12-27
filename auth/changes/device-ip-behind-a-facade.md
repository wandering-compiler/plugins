### A device signed in through your own facade keeps its address

A sign-in, sign-up confirmation, MFA verification or code redemption that your
project's own handler makes on the visitor's behalf (a facade over `SignIn`,
`ConfirmSignUp`, `VerifyMfa` or `CliToken`) registered the device without an IP:
the visitor's `X-Forwarded-For` never reaches a call one hop behind the gateway.
The device's IP (and the sign-in history's) is now the address the gateway
resolved behind its trusted proxies (`x-w17-client-addr`), which an SDK from
v0.3.2 writes on every backend call and relays with the principal; the first
`X-Forwarded-For` hop stays the fallback for an older gateway. Nothing about a
device's identity rests on the address.
