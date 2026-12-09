# Cross-service and enterprise account control

An identity can be valid in one service while lacking authority in another. Map the exact trust relationship among application, IdP, support portal, billing service, provisioning system, and organization directory.

## Token and identity boundaries

Obtain a legitimate token for controlled service A and identify its intended audience, scopes, subject, and tenant. Present it only to authorized service B using an appropriate read fixture. If accepted, verify whether the trust policy intentionally permits shared audience or delegation before reporting a bypass.

Separate direct token acceptance from token exchange. An exchange endpoint may intentionally convert one credential into a narrowly scoped downstream token; test whether requester, target audience, subject, and allowed scopes stay within delegation policy.

Different token types can take different middleware paths. Compare bearer, sender-constrained, API-key, session-cookie, and service-account paths only where the application actually supports them. Do not assume every supported credential must have identical revocation semantics.

## SCIM import and global principal

Record global account ID, tenant membership ID, provider externalId/username/email, verified domain, and provisioning admin authority. Test create, update, import-match, and deactivation separately. A match may use username while a domain guard checks email; this disagreement can matter even if both values are individually well-formed.

Use two controlled tenants and global users. Establish an allowed update within tenant A, then test an A-admin update that would rebind controlled B outside A's management scope. Prove the actual global recovery or login effect; an altered SCIM response or local display field is insufficient.

## Support and ticket identity

Map login identity -> support SSO subject -> ticket owner/sender -> message visibility. A mail sender label is not automatically a verified identity. A support portal may expose a message to someone claiming the sender address even when the message contains a recovery link for a different recipient.

Use an isolated helpdesk or test inbox fixture. Trigger no real support interactions. Demonstrate the routing/read edge with a harmless unique marker first. A support impersonation feature is not itself a bug; test who can invoke it, which customer identity it selects, and whether it grants powers outside the operator's authorized support role.

## Billing, invitations, and ownership

Follow any operation that writes another account's email, role, or linked identity: billing contacts, gift subscriptions, organization invitations, transfer requests, collaborator conversion, imports, or account merge. A billing address is not necessarily a recovery address. Trace the shared field or synchronization job that makes it one.

The business-logic skill owns the financial/workflow invariant; this module owns the demonstrated path from that write to account authority. Both can cite the same historical case without duplicating the entire test procedure.

For invitations, bind recipient policy, intended tenant/role, accepting principal, expiry, and use count. A transferable invitation can be intentional. A vulnerability depends on exceeding its intended authority, such as accepting another tenant's role or linking an invitation to an unrelated verified principal.

## Delegation and relationship removal

Test what survives removal of a collaborator, organization membership, support grant, SSO link, or delegated integration. Compare existing work with initiation of new protected work. Inspect queues/caches within documented propagation windows before claiming persistent access.

A global user's unrelated tenant membership should often survive removal from one organization. Avoid a proposed fix that globally locks out legitimate independent memberships to address one tenant-scoping flaw.

## Domain ownership and recycled identities

Domain possession, mail delivery, and employee membership are distinct assurances. Review domain verification expiry, stale enterprise claims, alias changes, and automated JIT enrollment through source or test tenants. Do not register third-party expired domains or acquire real recycled numbers to test a speculative chain.

Document which administrative privileges and prior relationships make the flaw reachable. Remediate at the identity-management boundary and the consuming service, using stable identifiers and narrowly scoped field-management authority.
