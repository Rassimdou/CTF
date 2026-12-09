# Passkeys and device authorization

Use authenticators, phones, browsers, and tenants you control. These mechanisms involve several identities: the browser session, local account, authenticator credential, physical/synced device, and approving user. Record them separately.

## WebAuthn trust model

The relying party must validate the signed ceremony against its stored challenge and credential. The user-verification flag matters when verification is required. User presence and user verification are different. A zero signature counter is permitted for some authenticators, and a counter anomaly alone does not prove cloning. Consult the deployed library and [WebAuthn specification](https://www.w3.org/TR/webauthn-3/) for exact processing requirements.

Do not infer that a passkey is hardware-bound, unsynced, or phishing-proof across every recovery route merely from its label. Record the concrete deployment and fallback model.

## Registration binding

Start registration from A's authenticated profile with a local test authenticator. Compare the challenge record's intended user with the credential owner written at completion. With a fresh fixture, present A's completed ceremony under B's controlled session or mutate a redundant user selector. A valid signature for a ceremony does not authorize attaching the credential to a different principal.

Review authorization to add, rename, disable, or replace credentials. Distinguish credential metadata changes from attaching an authentication key. Knowing a public credential identifier does not demonstrate knowledge of its private key; prove any unauthorized effect and do not inflate factor disruption into login capability.

## Authentication binding

Verify that credential selection and any returned user handle resolve the same stored principal. Exercise mismatches using local authenticator fixtures that preserve the cryptographic validity of the part being tested. Arbitrarily changing signed bytes normally breaks the signature and cannot isolate a missing ownership check.

Check challenge freshness, ceremony type, expected origin/RP context, required verification, and replay at the server's final session-issuance step. When cross-origin ceremonies or related-origin configurations are deliberately supported, compare against their explicit policy rather than declaring all cross-origin use invalid.

## Lifecycle and fallback

Test account recovery, factor reset, device revocation, synced credential removal, and adding another credential from a lower-assurance session. The authenticator's security can be intact while application enrollment or recovery is weaker than intended.

An attacker needing the physical authenticator is a different model from a remote anonymous attacker. State physical proximity/access and required interaction. Use your own authenticator; do not extract third-party device secrets.

## OAuth device authorization

[RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html) distinguishes the device's polling credential from the user-facing approval code. They bind one pending transaction to the approving user. Respect server-provided polling intervals and terminal denial/expiry states.

In a controlled pair of devices/browsers, record transaction A and transaction B. Approve A through the legitimate user's UI, then verify only A's device transaction can obtain its intended authorization. A user deliberately approving A's code is normal behavior; it is not code substitution unless the approval UI or binding points to a different transaction.

Check whether changing a user-facing code after login applies approval to an unreviewed device, whether denied/expired transactions later activate, and whether a consumed transaction creates additional unintended grants. Do not use device-code phishing against people.

## QR pairing and push approvals

Treat QR contents as either a bearer pairing secret, an opaque transaction reference, or a navigation URL according to evidence. Trace who can display it, who approves, and which device receives authority. A scanned QR code does not automatically prove user intent to enroll the displayed device.

Use local fixtures to test stale approval, transaction substitution, and mismatched action details. Check that approval of one login cannot approve a factor change or transaction of a different amount. Never generate repeated approval prompts to simulate fatigue on a real user.

## Evidence and fixes

Record credential owner, ceremony/transaction ID fingerprints, approval details, and resulting session principal/assurance. Enforce the same bound transaction at validation and commit; distinguish authentication-key possession from recovery authority; preserve documented synced-passkey and counter behavior. Regress valid normal and recovery flows as well as each mismatch.
