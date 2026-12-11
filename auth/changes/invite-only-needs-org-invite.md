### invite_only says it needs org_invite

`invite_only` closes registration only when the `org_invite` feature is on. Without it the setting did nothing, and its description did not say so, so a project could read as closed while anyone could sign up. The description now says it plainly. A realm that declares `auth_model { registration: REGISTRATION_INVITE }` is told by codegen when `org_invite` is missing.
