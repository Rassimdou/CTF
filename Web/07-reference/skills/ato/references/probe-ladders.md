# Controlled probe ladders

Each rung is a test, not a separate finding. Group results by root cause and proven boundary. Use owned accounts or local fixtures, a valid baseline, an appropriate denial control, and durable identity evidence. A status code alone is never the oracle.

## 0 — Alternate paths to account authority

Map observed browser, mobile, API, legacy, embedded, bulk, CLI, and configured-provider routes for the same protected action. Compare starting principal, assurance, target selector, and guard at commit. An alternate route is not a vulnerability until it grants authority that the actor should lack. Do not invent endpoints or scan unrelated providers. See [surface mapping](attack-surface-mapping.md).

## 1 — SAML consumption

Use [SAML validation](saml-validation.md). Establish the configured trusted signer and a successful authentic fixture. Separately test untrusted signing keys, unauthenticated consumed identity data, validator/consumer node disagreement, context restrictions, timing, and replay.

A signed Response can authenticate an enclosed Assertion; signature placement alone is not a defect. Wrong-audience and time tests need authentic signed fixtures. A wrapping test must show that the server consumes identity outside the authenticated scope. Verify immutable principal, protected capability, role, and JIT-provisioning prerequisites. An unchanged principal despite parser differences supports a narrower conclusion.

## 2 — Redirects and transaction state

Identify the protocol field before choosing mutations:

| Field | Baseline | Controlled variation | Required observation |
| --- | --- | --- | --- |
| OAuth redirect URI | Actual registered URI | One scheme/host/port/path/query change at a time | Effective authorization and exchange validation |
| SAML RelayState | Legitimate opaque state or landing location | Another controlled transaction or destination | Actual correlation/navigation behavior |
| Application return URL | Documented local route | Controlled external destination or normalization change | Browser's effective final destination |

Use locally controlled domains such as app.test and receiver.test in fixtures. Do not assume particular strings are accepted, that a few rejections prove a sound validator, or that all fields share matching rules. Encoding and fragments require observing the actual parsing/navigation sequence; do not infer artifact leakage from a URL alone.

An open redirect can be a separate scoped finding. Call it an ATO chain only if a usable artifact actually reaches the controlled receiver and can produce the claimed authority.

## 3 — OAuth authorization-code exchange

1. Establish client type and requirements from registration/configuration or authoritative flow evidence. Error strings on a garbage code do not determine public versus confidential status.
2. Complete a valid controlled flow with an S256 challenge. Use a fresh issued code for each verifier test so consumption or expiry cannot confound the result.
3. Compare correct, absent, and mismatched verifier exchanges under otherwise equivalent conditions. An authorization page appearing without a challenge proves nothing about completed exchange enforcement.
4. Separately test code consumption and expiration using authentic codes and supported test clocks where available.
5. For a code-acquisition chain, demonstrate how the actor obtains the controlled target's code, satisfies or bypasses all actual redemption bindings, and receives meaningful target authority.

Not every OAuth defect needs an open redirect, public client, or absent PKCE. A replay finding with a prior-code prerequisite is valid but is not proof of arbitrary code acquisition. Token issuance alone does not identify a victim or establish full account management. See [federation](federation-and-linking.md) and [token validation](jwt-and-token-validation.md).

## 4 — Token context

Use legitimately issued controlled tokens or a local signer fixture to vary audience, issuer, purpose, tenant, and timing while keeping relevant cryptographic checks valid. Arbitrarily editing signed claims tests signature handling first.

A sibling-client token unexpectedly accepted by the target can demonstrate audience confusion. Verify its actual principal, group mapping, and protected capabilities. Do not generalize one privileged token to every token from that issuer. A valid token accessing only its intended principal and scope is normal.

## 5 — Managed identity and provisioning

Map the application's configured IdP APIs and SCIM authority from documentation, captured traffic, and source. Testing the app does not authorize the provider's entire estate.

Where explicitly authorized, use disposable identities to compare provider-side mutable attributes with application identity lookup. A permitted self-attribute update is not takeover. Trace any unverified value through normalization, linking, recovery, and a changed immutable principal. For SCIM, distinguish tenant-managed attributes from global credentials and preserve provisioning-admin/domain prerequisites. See [cross-service authority](cross-service-authority.md).

## 6 — Intermediate sessions and factors

Record which credentials exist before MFA completion. Use an explicitly protected read whose denial and harmless private marker are known. Compare equivalent states with and without non-session UI cookies; UI navigation alone is not server authorization.

An intermediate cookie returning only mfa_required is expected. A protected capability granted before required MFA supports an assurance bypass, retaining the password or earlier-authentication prerequisite. Test enrollment/recovery separately. See [factors](factors-and-sessions.md) and [passkeys](passkeys-and-device-auth.md).

## 7 — Exposed authentication artifacts

Review only in-scope supplied logs, bundles, source maps, redirects, mail fixtures, or client captures. Identify whether an apparent credential is public configuration, expired, scoped, or genuinely secret. Do not use accidentally discovered third-party credentials to access accounts.

For owned fixtures, establish authority through documented non-mutating reads, local harnesses, or explicitly authorized reversible sandbox actions. Neither If-Match: *, a wrong ETag, nor OPTIONS is a guaranteed non-mutating permission oracle across arbitrary implementations. Conditional write headers do not make a write safe.

An artifact without demonstrated authority is an exposure hypothesis or a narrower information disclosure, not automatically informational and not automatically ATO. See [browser boundary chains](browser-boundary-chains.md) and [mobile/desktop](mobile-desktop-auth.md).

## 8 — Lifecycle and concurrency

Track password, recovery contact, membership, SSO linkage, factor, refresh-family, and token-type transitions independently. Compare residual capability with the actual revocation promise and window.

Use deterministic local barriers for races. Reusing a one-time artifact or undercounting rejected guesses can violate an invariant; neither makes an incorrect OTP correct. Demonstrate the exact persisted effect and classify it narrowly. See [recovery sequences](recovery-sequences.md) and [races and lifecycle](races-and-lifecycle.md).

## Reporting contract

Separate observation, hypothesis, and demonstrated account authority. Keep material prerequisites in the report and untested coverage in internal assessment notes. Historical precedents belong in [curated cases](disclosure-cases.md); unnamed anecdotes and claims about payout rankings or competition are not evidence.
