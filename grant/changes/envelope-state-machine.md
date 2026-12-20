### The envelope's status is a state machine the storage tier enforces (read first)

`Envelope.status` is an enum column with a declared lifecycle (the w17
security contract, `(w17.state)`): an insert writes `proposed`; the
backoffice's `approve` and `reject` start from `proposed` only; an approval
supersedes the organization's previous `approved` version; `rejected` and
`superseded` are final; nothing is deleted. The generated storage handler
enforces it for every caller, in the write's own statement, so the plugin's
statements no longer guard the status by hand. It needs a w17 platform and
SDK that carry the security contract (`w17/contract.proto`).

What changes for a project:

- **A decision of an envelope that is not waiting** (`ApproveEnvelope` or
  `RejectEnvelope` of an approved, rejected or superseded one) answers
  `FAILED_PRECONDITION` with the code `TRANSITION_NOT_ALLOWED`. It answered
  `NOT_FOUND` with `ENVELOPE_NOT_PENDING` ("That envelope is not waiting for a
  decision."), which is gone, with its catalogue sentence. An id that names no
  envelope is still `NOT_FOUND`. A client branching on
  `ENVELOPE_NOT_PENDING` branches on `TRANSITION_NOT_ALLOWED` instead.
- **`decided_by` is the caller, written by storage.** The storage requests
  `ApproveEnvelopeRowReq` and `RejectEnvelopeRowReq` lost their `decided_by`
  field (number 2, reserved): code of the project's own that called those
  storage methods drops it. `InsertEnvelope` refuses a call without a
  verified user.
- **The stored values are unchanged.** The enum's value names are the
  lower-case strings rows already hold (`proposed`, `approved`, `rejected`,
  `superseded`), so existing rows, the API's `status` strings and a fixture
  seeding an approved envelope (SPEC.md) stay valid as they are.
- **The column changes type, and the next migration asks how.** A text
  column becoming an enum creates a database enum type, which w17 does not
  convert on its own: `w17ctl migrate check` reports the change of
  `<table>.status` (the table is `<activation>_envelope`, e.g.
  `grant_envelope`) as needing a decision. Run `w17ctl migrate check
  --write` and decide it `custom:` with SQL that converts the column in
  place. On PostgreSQL (the enum type is named `<table>_status`):

  ```sql
  CREATE TYPE grant_envelope_status AS ENUM ('proposed', 'approved', 'rejected', 'superseded');
  ALTER TABLE grant_envelope
    ALTER COLUMN status TYPE grant_envelope_status USING status::grant_envelope_status;
  ```

  On MySQL:

  ```sql
  ALTER TABLE grant_envelope
    MODIFY status ENUM('proposed', 'approved', 'rejected', 'superseded') NOT NULL;
  ```

  Use your activation's table name, and keep the values in this order (it is
  the enum's declaration order). Every existing row converts, because every
  row holds one of the four values. The local loop
  (`w17ctl stack build`) rebuilds its database and asks nothing.
