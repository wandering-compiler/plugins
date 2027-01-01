### `product_roles`: a method one role holds alone

A product's role may hold permissions exclusively, and another role may say
which such role it assigns (`exclusive` and `assigns` of `(w17.acl_roles)`, from
w17 0.4). An advisor then makes people clients without holding what only a
client does.

- The ceiling (`PRODUCT_ROLE_ABOVE_CALLER`) does not ask a caller whose role
  `assigns` the given one for its exclusive permissions. Every other permission
  of it they must still hold. It applies to giving, taking and inviting, and to
  managing a member who holds the role.
- A role the identity defines cannot carry an exclusive permission
  (`PRODUCT_PERMISSION_UNKNOWN`); one defined before the product made it
  exclusive stops granting it on the next request.
- The rules arrive in a generated setting of their own,
  `w17_exclusive_product_roles`; w17 refuses the two fields on an auth plugin
  without it. They take effect when the identity is deployed.
- Without the two fields nothing changes.
