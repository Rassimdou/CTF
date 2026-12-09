# SAML validation without false positives

Use controlled tenants or local federation fixtures. Preserve the deployed library, configuration, signing trust, and identity mapping in every test. An assertion generated with a test key is meaningful only relative to which keys the relying party intentionally trusts.

## Signature scope before payload mutation

Map the received document, every signature reference, the exact node each reference resolves to, and the exact assertion/claims consumed for identity. A correctly validated signature over a Response can cover its enclosed Assertion. An unsigned Assertion inside that correctly signed scope is not inherently a defect.

The relevant question is whether the identity-bearing data is authenticated by the configured trust relationship. [OWASP SAML guidance](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html) discusses signature validation and wrapping defenses. Apply its principles through the deployed library's supported validation path rather than constructing a bespoke XML verifier.

## Discriminating fixture families

| Fixture | Keep constant | What it tests | What it cannot establish alone |
| --- | --- | --- | --- |
| Known-good signed response | Issuer, recipient, user, time | Working baseline | Security of other forms |
| Same form, untrusted signer | Structure and intended principal | Trusted-key enforcement | Claim validation |
| Signed-scope mapping | Authentic valid document | Which element validation covers | A bug from signature placement alone |
| Duplicate identity-bearing structure | Valid signed subtree in local fixture | Validator/consumer node disagreement | ATO without changed principal |
| Duplicate XML IDs | Controlled fixture | Ambiguous reference resolution | Every wrapping variant |
| Signed wrong audience/recipient | Authentic configured signer | Context restrictions | Cryptographic bypass |
| Expired authentic assertion | Signature and identity unchanged | Time enforcement and allowed skew | Replay-cache behavior |
| Same assertion after first completion | Exact authentic artifact | Transaction/assertion reuse | Unauthorized effect from repeated response |

Where NameID/comment/text parsing is suspected, compare the canonicalized signed content with the application's consumed identity in a local fixture. Different parser representations are a lead; demonstrate a changed identity selected outside the authenticated meaning. Do not ship a large wrapping-payload spray against production ACS endpoints.

## Correlation and relay state

Identify SP-initiated versus supported IdP-initiated login. A missing request ID in a supported unsolicited flow is not automatically bypass. For initiated login, map the expected transaction and destination before accepting the response.

RelayState may represent opaque server-side state, a post-login landing location, or a application-specific reference. It is not interchangeable with an OAuth registered redirect URI. Test the behavior it actually controls. An untrusted landing redirect is not SAML assertion theft unless the application exposes a usable authentication artifact through that navigation.

## Trust configuration is another attack surface

Review who can create/update/delete IdPs, certificates, domains, audience settings, claim mappings, and enforcement flags. A perfectly implemented signature check is useless if an unauthorized caller can replace the trusted certificate or disable verification.

Test configuration writes using local fixtures or explicitly authorized disposable tenants. Record whether the caller is anonymous, an ordinary tenant user, or an admin of another tenant. An admin managing its own tenant's IdP can be expected behavior; changing global trust outside that authority is a different finding.

## Provisioning effects

After successful assertion consumption, verify the resulting immutable principal, local role, tenant membership, and any JIT-created account. Authentication bypass, unauthorized new-account provisioning, and takeover of an existing account are related but distinct results.

Check which claims are authoritative for role and ownership, including defaults applied when optional claims are absent. Document special configurations and required pre-existing membership. Do not infer that an arbitrary asserted role becomes an actual privileged role.

## Regression

Retain a legitimate signed-Response-only fixture where supported, signed-Assertion fixtures where supported, correct initiated and unsolicited flows, and appropriate time-skew cases. Add failing fixtures for the demonstrated mismatch, including its downstream principal mapping. Verify the fix neither accepts unsigned consumed data nor blocks legitimate federation configurations unnecessarily.
