### A realm without organizations builds with service_account again

0.2.1 broke the build of a project that turns `service_account` on without
`org_membership` (a platform's own backoffice, one organization): the code
that feature stages named a type only `org_membership` generates, and the
bundle failed on `undefined: pb.AddOrgMembershipReq`. It names none now.
Nothing changes where organizations are on.
