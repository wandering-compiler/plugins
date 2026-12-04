### One account per mailbox: aliases of an address are refused (`email_aliases`)

**This changes behaviour for existing projects.** Until now an account was
unique per address spelling, so one inbox could hold many verified accounts:
jane@gmail.com, jane+1@gmail.com, j.ane@gmail.com and jane@googlemail.com were
four. From this release an account is unique per **mailbox** under the new
setting `email_aliases`, whose default `reject` refuses an alias of an address
that has an account (`EMAIL_TAKEN`) at sign-up, sign-up confirmation, OAuth
account creation, the admin's `CreateAccount` and `UpdateAccount`, and machine
accounts. Set `email_aliases=allow` to keep the old behaviour.

- **What is one mailbox.** The address lower-cased and trimmed; for gmail.com,
  googlemail.com, outlook.com, hotmail.com, live.com, msn.com, icloud.com,
  me.com, mac.com, fastmail.com, fastmail.fm, proton.me, protonmail.com and
  pm.me without its `+tag`; for Gmail also without dots, googlemail.com read as
  gmail.com. Every other domain keeps its `+` and dots.
- **Lookups follow the mailbox.** Sign-in, the password reset, OAuth linking,
  the invite-only sign-up gate, accepting an invitation, the person's list of
  invitations and the check that an invitee is not already a member match the
  address or its mailbox, the exact address first: jane+1@gmail.com signs in to
  jane@gmail.com's account, and an invitation to jane@gmail.com admits
  jane+work@gmail.com. One pending invitation per organization and mailbox.
- **The address as typed is kept** (`User.email`): it is the one mail goes to
  and the one shown. The mailbox is a new nullable unique column,
  `User.email_key`; invitations get `OrgInvite.email_key` and a second partial
  unique index on `(org_id, email_key)`. Your next migration adds them.
- **Existing accounts get their key at boot,** from a background pass the
  plugin starts (oldest first, in batches, safe on several replicas, retried
  until it finishes). Two existing accounts on one mailbox are **never
  merged**: the older one gets the key, the later one keeps none and still
  signs in with its own exact address, and the pair is reported through the
  error reporting (Sentry) with both user ids and no address — at every boot,
  until you change or erase one of the two addresses. Invitations sent before
  the release match by their address alone until they lapse.
- **Machine accounts count too.** Bots addressed ops+ci@gmail.com and
  ops+deploy@gmail.com are one mailbox, so the second `CreateBot` is refused.
  Existing ones keep working (the collision rule above); give new ones
  addresses on a domain that is not in the list, or set `email_aliases=allow`.
- An `email_aliases` value other than `reject` or `allow` refuses the boot.
