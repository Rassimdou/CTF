# Map the account-control surface

Use this module when the application is unfamiliar or an assessment claims broad lifecycle coverage. Map what the application actually exposes before selecting probes. No finite checklist establishes the absence of ATO.

## Four maps that answer different questions

1. **Principals:** immutable user, organization, service account, guest, device, external provider subject, and any merged aliases. Distinguish account ownership from tenant membership.
2. **Authority:** password-only session, factor-pending session, full session, recent step-up, support impersonation, provisioning admin, API key, delegated token, and recovery grant. Record the operations each is intended to authorize.
3. **Transitions:** creation, verification, login, recovery, linking, factor change, transfer, deactivation, deletion, restoration, migration, and revocation.
4. **Entry points:** browser, mobile, desktop, CLI, REST, GraphQL, RPC, embedded widget, bulk import, background worker, and the app's configured IdP APIs.

For each protected action, connect all four maps. Do not assume two routes have identical security requirements merely because they sound similar. Record an alternate route only when observed in traffic, source, client manifests, documented APIs, or an authorized discovery activity.

## Authority graph

Represent each edge as:

```text
starting principal + authority level
  -> reachable operation + supplied proof + target selector
  -> authoritative state change
  -> resulting principal + authority level
```

High-value edges include recovery contact replacement, factor enrollment, global-account linking, staff-to-collaborator conversion, and tenant import rewriting a global identity. An edge that only changes display data is not equivalent.

Label each edge observed, source-supported, inferred, rejected, or untested. Never combine an inferred edge with a proven one and describe the entire chain as confirmed.

## Record route parity

| Action | Normal route | Alternate route | Required assurance | Target selector | Guard at commit | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Change recovery contact | Observed URL/method | Observed URL/method | Product requirement | Stable principal | Function/transaction or runtime check | Captured control |

Repeat a controlled action through a second route with the same principal and starting state. If a guard differs, test the protected capability and identify the missing prerequisite. Do not count every route as a separate bug when one shared root cause explains them.

## Recovery dependency map

For every account-control credential, ask what can replace it. A passkey may be secure while email recovery bypasses its assurance; an SSO-only account may retain a usable local password; a disabled factor may still have valid recovery codes.

Record cycles such as email resets password, authenticated session changes email, and password-only recovery enrolls a new factor. Check whether each edge satisfies the intended assurance level. Circular recovery is not automatically defective; unauthorized entry into the cycle is the question.

## Identity source map

List every writer of principal labels and every consumer that trusts them:

- Signup and profile update.
- Checkout, billing, gift subscriptions, and contact imports.
- Helpdesk integration, message sender association, and support recovery.
- Federation claims, JIT provisioning, SCIM create/update, invitations, and migrations.
- Administrative merge, ownership transfer, deletion/recreation, and synchronization jobs.

Compare the issuer's assurance with the consumer's assumption. A verified email means control of that address under a particular flow; it does not automatically prove employment, ownership of a pre-existing global account, or control of a different normalized address.

## Coverage boundaries

Mark unavailable paths explicitly: no mobile build, no second tenant, no recovery mailbox, no source, no supported test clock, or no permitted factor changes. A plan may include those as deferred cases without blocking independent authorized work.

Use the [test catalog](test-catalog.md) to select relevant cases, not to manufacture endpoints. Prefer depth on reachable consequential transitions. For source-only work, record the revision and state when external provider behavior remains unknown.
