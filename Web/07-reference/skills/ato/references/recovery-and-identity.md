# Recovery and identity lifecycle

## Recovery artifact binding

Build a matrix for reset tokens, magic links, email/phone confirmations, recovery codes, and any intermediate recovery JWT. Record the exact principal, purpose, destination, issuance time, expiry, consumption rule, session requirement, and identity version.

Use tokens generated for controlled A and B and distinct sessions. Probe meaningful mismatches individually:

| Variable changed | Property to verify |
| --- | --- |
| Account selector with A's valid token | Proof cannot authorize B |
| Purpose or consuming endpoint | Verification token cannot become reset authority |
| Recipient representation | One intended destination; no arbitrary added recipient |
| Email or phone after issuance | Token semantics stay bound or invalidate appropriately |
| Token already consumed | No additional sensitive effect |
| Issuance versus new reset completion | Old proofs follow the actual invalidation policy |
| Session versus anonymous completion | No confused identity derived from ambient session |

Try alternate encodings or scalar/array shapes only where source or observed parsing suggests multiple interpretations. A scalar-to-array error matters when account selection and message delivery interpret it differently. Do not assume every framework accepts duplicate keys, nested objects, or arbitrary parameter names.

Inspect the actual controlled inbox and the final account ID after reset. A masked recipient display or response saying “sent” is not evidence of token delivery. Do not paste full reset links into logs or reports.

## Reset link origin and leakage

For a controlled account, inspect how the application chooses reset origin: configured public URL, request host, forwarded headers, tenant settings, or supplied redirect destination. A modified response URL alone does not prove that a usable reset capability reaches an untrusted origin.

When investigating a leak, establish the exact transport and recipient: browser navigation, referrer, analytics payload, email link rewriting, application logs, or mobile callback. Modern browser referrer behavior, URL fragments, token expiry, and one-time consumption may prevent the hypothesized leak. Demonstrate only with owned fixtures and a controlled receiver already in scope.

If a chain needs the target to click a link, name that prerequisite. Do not label a token that requires target interaction “zero-click.” No real-user messages or external credential collection are part of this skill.

## Contact changes and identity normalization

Map current contact, pending contact, verification flags, and recovery eligibility separately. A notification to the old address may be legitimate; a proof for the new address delivered solely to the old address is a different issue.

Issue proof for A, change the pending contact to controlled B, then consume the proof. Compare the verified value and immutable principal at every step. Test both pending and already-verified starting states if meaningful. Check email aliases, case, whitespace, or provider normalization only when they can cause a real identity collision. An email local part is not universally case-insensitive; do not prescribe indiscriminate normalization as a fix.

Inspect non-authentication writers of identity: checkout contact data, support SSO, invitations, imports, profile synchronization, and provisioning. Determine whether the write updates a cosmetic field or the actual recovery identity.

## Pre-account takeover

Model two distinct phases: A creates or links an identity before B's legitimate enrollment; B later claims the identity or begins using the account. Then determine whether A retains access through a password, session, linked provider, pending email change, or old recovery artifact.

Use a controlled B inbox but do not allow A to consume B's verification proof except in the explicitly simulated legitimate-owner phase. Record who performed each action. Verify whether takeover affects B's later private data or authority. A reserved address that B can securely recover, without retained A access, is not the same finding.

Also inspect deletion/reactivation and recycled contact handling against the product's documented lifecycle. Do not assume an attacker can obtain a recycled phone number or deleted domain without proving that prerequisite in a controlled model.

## Targeted fixes

Use purpose-specific random proofs, single-use consumption at commit, explicit expiry, and principal/destination/version binding. Separate pending contacts from trusted recovery contacts. Derive delivery from authoritative records and validate exactly one intended recipient. On ownership transitions, review old sessions and linked identities as well as passwords.

Background: [OWASP recovery guidance](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html). Consult current provider behavior for concrete implementation details.
