# JWT and other token trust boundaries

Read token structures locally and redact values. Decoding is not signature verification. Separate access tokens, ID tokens, refresh tokens, recovery grants, invitation tokens, signed cookies, and provider-internal credentials even if they share a format.

## Validation chain

Trace untrusted serialized input -> format/type selection -> permitted algorithm and trusted key -> cryptographic verification -> issuer/audience/purpose/time checks -> principal/tenant mapping -> operation authorization. A verified signature can still belong to the wrong context. [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) recommends explicit validation rules for distinct JWT kinds and trusted issuer/audience handling.

Inspect the deployed library/version and caller options before choosing probes. Do not assume that recognizing an algorithm name, parsing a key identifier, or containing a signature establishes trust.

## Controlled token substitution

| Test | Keep valid | Change through legitimate issuance/fixtures | Evidence |
| --- | --- | --- | --- |
| Sibling-client token | Trusted issuer signature | Intended audience/client | Unexpected protected scope/principal |
| Wrong-issuer token | Signature valid for its real issuer | Issuer trust domain | Consumer uses untrusted authority |
| Cross-purpose token | Valid artifact for its purpose | ID/reset/invite token at access endpoint | New authority beyond original purpose |
| Cross-tenant token | Valid token for tenant A | Resource/tenant B selector | Boundary crossed despite tenant claim |
| Expired/not-yet-valid token | Authentic signature | Test clock or fixture timing | Session or operation outside allowed window |
| Changed role after issuance | Original authentic token | Current membership/revocation state | Authority contrary to lifecycle policy |

These tests require authentic tokens with controlled claim differences. Editing `aud`, `iss`, or `exp` without re-signing tests signature handling first; its rejection cannot prove the individual claim was checked.

## Algorithm and key selection

In a local harness, test configured algorithm allowlists, unsigned input rejection, key-type consistency, and whether attacker-supplied key material or key URLs can become trusted. A public key is not a shared signing secret. A `kid` selects among trusted keys; it should not independently choose a filesystem path, arbitrary network source, or issuer outside the configured trust set.

Do not conduct broad secret cracking or scan remote key-fetch endpoints as part of this skill. For a weak-key hypothesis, use source/configuration evidence or controlled test keys. Explicitly identify any demonstrated key-selection weakness and resulting authority.

## Key rotation and caches

Review cache scope by issuer/tenant, key identifiers reused across trust domains, and the handling of removed keys. A grace period for old signing keys can be intentional; compare observed acceptance with configured rotation policy. Different components can disagree on keys or validation settings even when they share one issuer.

Where nested signed/encrypted tokens exist, trace every cryptographic layer the consumer relies on. Successful decryption is not proof of issuer authenticity unless the scheme and trust model provide it. Keep parsing, authentication, and authorization conclusions distinct.

## Sender-constrained tokens

For DPoP or other proof-of-possession mechanisms, inspect key binding and the proof's method/URI/replay relationship rather than simply switching a header label. [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) describes DPoP proof binding and validation. Test with owned keys and issued tokens; verify that a token bound to A's key cannot be used with B's proof or silently downgraded to an unbound path where policy forbids it.

A token that the service intentionally issued as bearer remains bearer. Do not claim a downgrade without showing that the specific protected token/operation promised sender constraint.

## Outcome and remediation

Prove the resulting principal, tenant, scope, and meaningful action. Unexpected token acceptance can widen blast radius without granting full account management. Fix shared validation boundaries, segregate keys and purpose profiles, validate authenticated claims before mapping identity, and cover alternate consumers in regression tests.
