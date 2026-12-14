### step_up requires authenticate_turnkey

`step_up` reports when a session last stepped up in the authentication
answer (`AuthResp.stepped_up_at`), a type only `authenticate_turnkey`
builds. A project that enabled `step_up` without it got a bundle that did
not compile. The manifest now says so, and the feature is refused without
it. A step-up confirms a signed-in session, so every project that uses it
already has sign-in.
