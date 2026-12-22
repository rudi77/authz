# SCIM provisioning

Let a customer's identity provider create and deactivate users and keep
group membership in sync, over SCIM 2.0
([RFC 7643](https://www.rfc-editor.org/rfc/rfc7643),
[RFC 7644](https://www.rfc-editor.org/rfc/rfc7644)).

The IdP decides **who** exists and who is in which group. You decide in
authz **what** a group may do, by giving it [roles](rbac.md#groups).
Provisioning alone never grants access.

## Set up a connection

1. Map the IdP to the tenant. `provider` and `issuer` must be exactly what
   the application sends to `resolve-context`, so for a token its `iss`:

   ```python
   mapping = admin.map_tenant_external(
       tenant.id,
       provider="azure_entra",
       issuer="https://login.microsoftonline.com/<tid>/v2.0",
       external_tenant_id="<tid>",
   )
   ```

   If the mapping exists already, `GET /v1/tenants/{id}/mappings` shows its id.

2. Issue a key that can do nothing but provision this tenant. Use the
   tenant's id, not its slug:

   ```python
   key = admin.issue_api_key(name="acme-entra-scim", scopes=[f"scim:{tenant.id}"])
   ```

3. Enter in the IdP:

   | Field | Value |
   |-------|-------|
   | Base / tenant URL | `https://<authz-host>/scim/v2/<mapping id>` |
   | Bearer / secret token | the key from step 2 |

4. Set the **`externalId`** mapping (next section), then provision.

5. Give the groups roles: `admin.set_group_roles(...)`.

## `externalId` must be the login subject

A provisioned user and a login meet at `(provider, issuer, subject)`.
SCIM's `externalId` is that subject. If it differs from the token's, the
login creates a second user without any access. E-mail addresses are never
used for matching, because they can be reassigned.

| IdP | `externalId` must be | Note |
|-----|----------------------|------|
| Entra ID | `objectId` (the token's `oid`) | The default mapping uses another attribute: change it to `objectId` **before** the first sync. |
| Okta | the user's `sub` | Okta sends its user id. Compare it with the `sub` in your tokens: custom authorization servers may put the login name there. |
| Others | whatever ends up in the token's `sub` | |

`externalId` can't be changed later (`400 mutability`): delete the user in
authz over SCIM and provision again.

## What the IdP controls

- **`active: false` blocks the user in this tenant**, on the next decision,
  whatever memberships and groups say. Other tenants are not affected.
- **Deleting a user** also blocks them, permanently. If the IdP provisions
  them again, they return under the same id, and memberships created in
  authz count again.
- **Groups**: name and members belong to the IdP. The admin API refuses to
  change them (`409 group_managed_by_idp`); roles and deletion stay possible.
  Deleting a group deletes its role assignments too.
- An IdP sees only what it provisioned itself: no local groups, no users of
  other tenants or other IdPs of the same tenant.

Users are shared by all tenants, so later name or e-mail changes are stored
for this IdP only. `GET /v1/users` keeps showing the profile from creation.

### Prepare groups before the first sync

Create a local group with the IdP's group id as `external_id` and give it
roles, for example in the `authz bootstrap` spec. When the IdP provisions a
group with that `externalId`, it takes over the prepared one, **including its
roles**. The IdP's members replace the local ones.

Every change the IdP makes is in the
[audit log](operations.md#changes-to-groups-and-provisioned-users).

## Supported

| | |
|---|---|
| Resources | `Users`, `Groups`: `GET`, `POST`, `PUT`, `PATCH`, `DELETE` |
| Discovery | `ServiceProviderConfig`, `ResourceTypes`, `Schemas` |
| User attributes | `userName`, `externalId`, `active`, `displayName`, `name`, `emails`; others are accepted and ignored |
| Group attributes | `displayName`, `externalId`, `members` |
| Filters | `eq`, combined with `and`. Users: `id`, `userName`, `externalId`, `active`. Groups: `id`, `displayName`, `externalId`, `members`. Anything else: `400 invalidFilter` |
| Paging | `startIndex`, `count` (at most 200), `attributes`, `excludedAttributes` |
| Not supported | nested groups, bulk, sorting, ETags, `/Me`, password changes, `groups` on users |

- `externalId` is required for users (SCIM leaves it optional).
- A `PUT` without `active` leaves the user as active as they were.
- `PATCH` on a group answers `204` without a body.
- `AUTHZ_RATE_LIMIT_PER_MINUTE` counts for the provisioning key as well. A
  low limit makes the first sync of a large directory slow.
