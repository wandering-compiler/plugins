### Changing a member's kind needs the endpoint ACL

`UpdateOrgMembershipKind` now answers only a call the endpoint ACL gates, like the organization's other policy methods (email proof, two-factor, hosts, sign-up policies). In a domain without the ACL, a published kind-change route let any member change any co-member's kind: the role ceiling holds nothing when nobody holds a role. A project that changes kinds turns the endpoint ACL on and grants the method to the role that administers the organization.
