### An authenticator entry always names its service

An enrolment's otpauth:// URI took `totp_issuer` as its issuer and, when
it was empty, sent none: the authenticator app showed the entry as the
account's address alone, so someone with accounts at several services
under one address could not tell them apart. With `totp_issuer` empty the
issuer is now the host the enrolment arrived on (`app.example.com`). Set
`totp_issuer` to your product's name to show that instead. Entries enrolled
before keep their label; renaming one in the app, or enrolling again,
shows the new one.
