# Federation, linking, and provisioning

## Identity map

Record application principal, provider, issuer, subject, client/audience, tenant, verified claims, and local links. Different identity providers can issue the same subject string; an email can change or be unverified. Determine the application's authoritative lookup key rather than assuming it.

For each federation flow capture initiator, browser session, callback recipient, transaction binding, and resulting account. Use two controlled accounts and, where authorized, two test tenants/providers. Separate authentication from an explicit “link another login method” operation.

## OAuth and OIDC

Review callback transaction binding, authorization-code substitution, registered redirect handling, PKCE enforcement, issuer selection, token audience, nonce where applicable, and code consumption. Test each against the actual flow and library behavior.

Missing `state` alone is not a confirmed CSRF defect: a correctly implemented transaction-bound PKCE or OIDC mechanism may provide protection. Conversely, a parameter's presence proves nothing if it is not validated against the initiating transaction. Follow [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) for current OAuth security requirements.

Controlled tests include presenting A's completed authorization response in B's isolated login/linking transaction, exchanging a code with mismatched transaction details, and replaying an already consumed code. Do not assume code leakage bypasses PKCE or confidential-client authentication. Inspect which identity receives access and whether the result is login CSRF into A, linkage of A to B, or actual access to B.

For a redirect chain, prove every edge: authorization response reaches a permitted redirect; subsequent navigation exposes the relevant artifact; A can obtain it through the demonstrated path; the recipient can redeem it with required bindings; the resulting authority belongs to B. An open redirect by itself does not establish ATO.

## Account linking and unverified identity

Determine whether linking requires a recently authenticated local account plus independent proof for the external identity. Test a provider identity whose email is unverified only in a controlled provider/tenant or fixture. Verify whether matching email silently merges existing accounts.

After unlink/relink, inspect whether stale sessions or old subject mappings remain valid. Preserve legitimate enterprise provisioning rules, but confirm that a tenant cannot claim an unrelated global identity just by asserting an email.

For managed IdPs, inspect the app client's permitted attribute operations and the application's use of resulting claims. A hidden UI restriction may not exist at the provider API. Allowed mutation becomes an ATO issue only when downstream lookup or trust turns it into another principal's authority.

## SAML and enterprise SSO

Trace trusted issuer/certificate configuration to signature validation and the exact assertion consumed for identity. Review audience, recipient/destination, time conditions, request correlation where the flow requires it, subject/NameID mapping, and replay handling through the deployed library.

Distinguish supported IdP-initiated SSO from missing correlation in a flow that requires it. Check whether issuer normalization and tenant lookup select the same configuration. One tenant's admin-controlled IdP must not mint authority for another tenant merely by colliding on a label.

Use local fixtures and application tests for signed-assertion parsing discrepancies. Do not fetch or reuse third-party private keys or generate assertions against an unrelated production tenant.

## SCIM and provisioning

Map provisioning credential -> authorized tenant -> local membership -> global account. Compare `id`, `externalId`, username, emails, active state, and role fields as they are actually interpreted.

Using a controlled tenant admin, test whether create/update/import or deactivation changes only tenant-owned membership or unexpectedly rewrites global recovery identity. Preserve the admin and verified-domain prerequisites in the finding. A change allowed within the admin's real authority is not escalation.

For deprovisioning, check new authenticated operations after revocation, allowing documented propagation time. Observe whether SSO credentials, local passwords, API keys, and independent tenant memberships are intentionally separate.

## Fix and regression focus

Use stable provider/issuer/subject bindings, explicit account linking, verified claim semantics, and tenant-scoped provisioning permissions. Regress cross-account response substitution, duplicate code exchange, unverified-email collisions, mismatched issuer/tenant normalization, and provisioning updates to a global account outside the managed domain.
