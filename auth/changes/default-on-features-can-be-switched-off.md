### rbac, authenticate_turnkey and sign_in_turnkey can be switched off

A project that switched off one of these default-on features got a bundle
that did not compile: code every activation stages called storage queries
and named messages that exist only with the feature (`pb.SignInResp`,
`GetUserRoleGrants`, `RevokeSessionToken`, `ListUserSignInEvents`). That
code now lives in files staged with its feature: `SignIn` with
`sign_in_turnkey`, `Logout` and `ListMySignInEvents` with
`authenticate_turnkey`, the session's principal resolver with `rbac`. A
project that keeps them on sees no change. `make check-stage` now refuses a
storage call from a file that can be staged without the rpc it calls.
