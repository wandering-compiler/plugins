### The gateway can ask for a step-up before an endpoint answers

With `step_up` on, `Authenticate` now reports when the caller's session last
re-confirmed the person (`AuthResp.stepped_up_at`, Unix seconds; 0 when it
never did and for every caller that is not a session). A gateway generated on
the 0.3 codegen line reads it: an endpoint that declares `step_up` answers
only a session that stepped up recently enough, and refuses any other with
403 `STEP_UP_REQUIRED`. By default it asks a web caller for a step-up within
5 minutes before `CreateApiToken`, `IssueBotToken`, `CliAuthorize` and
`ApproveOAuthAuthorization` answer, so a script injected into a page cannot
turn the page's session into a credential that outlives it. The app asks the
person for their password or code (`ConfirmPassword`, or `RequestStepUpCode`
then `ConfirmStepUp`, which also accepts an authenticator app's code) and
repeats the call.
