# Curated ATO disclosure cases

Reviewed 2026-09-13–14. HackerOne cases use cached report JSON with resolved status; the original historical targets were not tested. The other entries explicitly distinguish author writeups, live platform summaries, and informational exclusions. These include narrower non-ATO outcomes deliberately, not 18 proven full takeovers. Read [evidence rules](disclosure-evidence.md).

## ATO-01 — Recovery recipient shape changes token delivery

- [GitLab, HackerOne 2293343](https://hackerone.com/reports/2293343): resolved; cached team-category summary with reproduction details.
- Evidence: a reset request accepting multiple email values delivered the reset capability to an additional address, enabling a password change without the target's interaction.
- Invariant: recovery proof is issued only to the verified destination bound to one intended principal.
- Preserve the distinction between obtaining a reset capability and bypassing any separately enforced second factor. Do not claim all downstream defenses were bypassed.

## ATO-02 — Verification race feeds automatic account conversion

- [Shopify, HackerOne 300305](https://hackerone.com/reports/300305): resolved; cached full report plus vendor summary.
- Evidence: email confirmation and email change could overlap, then an existing staff identity could be converted to collaborator access.
- Prerequisites include the matching staff account and partner workflow. A generic email-verification weakness is not sufficient by itself.
- Generalized regression: bind verification to an exact identity revision and separately authorize conversion.

## ATO-03 — Managed IdP and application disagree about identity

- [Flickr, HackerOne 1342088](https://hackerone.com/reports/1342088): resolved; cached full report.
- Evidence: provider-side email mutation, an unverified changed email, and application email normalization combined to select another account. The author used controlled accounts.
- Invariant: provider identity must map through trusted stable identifiers; an unverified mutable label is not sufficient.
- Merely calling an IdP's allowed attribute API is not ATO. Preserve the entire mismatch and identity-selection chain.

## ATO-04 — Provisioning authority overwrites global recovery identity

- [HackerOne SCIM, report 3178999](https://hackerone.com/reports/3178999): resolved; cached full report.
- Evidence: differing username/email handling during SCIM provisioning allowed an imported user's email to change, followed by password recovery.
- Prerequisites: a verified domain, working SSO/SCIM configuration, and provisioning administration. Do not describe it as anonymous or as a generic low-privilege-user defect.
- Invariant: tenant-scoped provisioning cannot rebind a global user's credentials outside its authority.

## ATO-05 — Billing unexpectedly provisions a recovery address

- [Chaturbate, HackerOne 394329](https://hackerone.com/reports/394329): resolved; cached vendor summary.
- Evidence: a manipulated purchase could set the email for another account with no existing email; password recovery then enabled control.
- Preserve both the purchase and missing-email prerequisites. Full request details are unavailable.
- Generalized review question: do contact fields written outside authentication become trusted recovery destinations?

## ATO-06 — Replayed code outlives the intended authorization window

- [Taskcluster, HackerOne 3734676](https://hackerone.com/reports/3734676): resolved; cached full source-based report.
- Evidence: code exchange failed to consume the code and checked credential expiry rather than the code row's expiry. The local PoC demonstrated replay and identity-bound credential issuance.
- Prerequisite: access to an authorization code. The practical exposure was also bounded by cleanup; do not equate credential maximum lifetime with guaranteed replay lifetime.
- This is code-replay exposure with a stated acquisition prerequisite, not independently demonstrated zero-click acquisition of arbitrary accounts.

## ATO-07 — Helpdesk routing crosses an identity trust boundary

- [Inti De Ceukelaire's Ticket Trick, published under Intigriti](https://medium.com/intigriti/how-i-hacked-hundreds-of-companies-through-their-helpdesk-b7680ddc2d4c): author writeup inspected live; describes vendor fixes and rewards, not a directly observed Intigriti triage record.
- Evidence: email-to-ticket integrations and unverified sender-based identity could expose verification/recovery messages or permit domain-based workspace enrollment.
- Invariant: access to ticket content or an address on a company domain must not automatically prove employee identity.
- Test only controlled mail-routing fixtures or specifically authorized integrations. Do not use the historical narrative as permission to message real support teams or access third-party workspaces.

## ATO-08 — Accepted case with insufficient public mechanics

- [Bugcrowd Dropbox disclosure](https://bugcrowd.com/disclosures/c4b1f9de-aacd-4480-9c92-42be18850e74/full-account-takeover-on-dropbox): live primary page says Resolved, P2; vendor summary describes a phishing-related takeover issue and a released fix.
- It establishes acceptance and interaction-related context, but not an exact technical sequence. Do not turn this title/summary into an invented OAuth, reset, or session exploit. No phishing workflow is supplied by this skill.

## ATO-09 — Required WebAuthn user verification omitted

- [Nextcloud, HackerOne 924393](https://hackerone.com/reports/924393): resolved; cached full report reviewed.
- The reported passwordless flow accepted authentication without required PIN/user verification. The actor needed the registered authenticator or physical proximity/access.
- Generalize to server-side enforcement of required UV on an authentic assertion. This is not evidence of remote authentication without the device.

## ATO-10 — Authentic token from the wrong audience

- [Argo CD, HackerOne 1889161](https://hackerone.com/reports/1889161): resolved; cached report and vendor summary, with [vendor advisory](https://github.com/argoproj/argo-cd/security/advisories/GHSA-q9hr-j4rf-8fjc).
- A same-issuer token intended for another audience could be accepted, with group mapping affecting privileges. Preserve token acquisition and the actual mapped groups.
- Regression uses an authentic wrong-audience token; a hand-edited broken signature does not isolate audience validation.

## ATO-11 — SAML wrapping under specific federation conditions

- [GitHub Enterprise Server, HackerOne 2579939](https://hackerone.com/reports/2579939): resolved; cached vendor summary, not a full request transcript.
- The summary describes XML signature wrapping under particular SAML configurations, including access to signed federation metadata from certain IdPs. Preserve configuration and network-access prerequisites.
- Use as a signed-scope/consumed-identity precedent, not as a universal ACS payload or proof all SAML deployments share it.

## ATO-12 — Native magic-link interception

- [Shopify Arrive, HackerOne 855618](https://hackerone.com/reports/855618): resolved; cached full report.
- A competing installed mobile application could intercept the relevant app link when the user opened the message; verification of the captured artifact yielded a session.
- Preserve installed-app and user-interaction prerequisites. Modern platform association and exact artifact handling must be established independently.

## ATO-13 — Pending MFA state survives a password change

- [HackerOne 743518](https://hackerone.com/reports/743518): resolved; cached vendor and researcher summaries.
- The disclosed mechanism concerns pending authentication state surviving a password change. Prior creation/access to that pending state is essential.
- Partial source visibility does not justify inventing a full request sequence. Review newly minted authority separately from previously issued access-token lifetime.

## ATO-14 — Pre-set password survives legitimate federated onboarding

- [Badoo, HackerOne 1074047](https://hackerone.com/reports/1074047): resolved; cached full report.
- A locally registered password remained useful after the legitimate owner entered through federation. Owner onboarding and retained access distinguish this from mere address reservation.
- Regression verifies the owner-used immutable principal and private marker from the earlier credential in an isolated client.

## ATO-15 — Configuration writer defeats SAML verification

- [Rocket.Chat, HackerOne 1049375](https://hackerone.com/reports/1049375): resolved; cached full report.
- An unauthenticated configuration path could affect the SAML certificate setting so verification was skipped; SAML configuration was a material prerequisite.
- Trace all writers of trust configuration, not just the signature-verification function. Use local or disposable-tenant fixtures for changes.

## ATO-16 — Untrusted ID4me authority supplies identity

- [Nextcloud, HackerOne 3489490](https://hackerone.com/reports/3489490): resolved cached record; technical mechanism verified against the [vendor advisory](https://github.com/nextcloud/security-advisories/security/advisories/GHSA-qqgv-fqwp-mjpp).
- The advisory describes missing JWT verification allowing a malicious ID4me authority to identify as another user. Applicability depends on the affected ID4me flow.
- Distinguish trusted signature, issuer authority, and selected local identity. Do not imply every Nextcloud authentication method is affected.

## ATO-17 — Factor disruption is not authentication

- [Nextcloud, HackerOne 3360354](https://hackerone.com/reports/3360354): resolved cached record; [vendor advisory](https://github.com/nextcloud/security-advisories/security/advisories/GHSA-fr8x-mvjg-wf9q) explicitly distinguishes removal from victim authentication.
- Missing ownership validation permitted taking away a WebAuthn second-factor device if its high-entropy identifier was known. The advisory says this did not allow authentication as that user.
- Use as a negative ATO-classification precedent: preserve identifier acquisition and disruption impact without inventing login capability.

## ATO-18 — Validation discrepancy with a limited identity oracle

- [Samlify, HackerOne 356284](https://hackerone.com/reports/356284): resolved; cached full report.
- The visible example concerns tampering/wrapping that escaped validation, but the shown parsed username remained the original identity.
- Acceptance supports the historical validation issue; that snippet alone does not establish changed-principal takeover. Seek the actual consumed identity before escalating the claim.

## Records excluded from accepted precedents

- [Bugcrowd NASA reset/email-change report](https://bugcrowd.com/disclosures/e79ae018-03b2-491e-8b59-e8953f18fbc2/account-takeover-via-password-reset-token-and-insecure-email-change-handling): live status Informational, P5; title alone does not establish accepted ATO.
- [Bugcrowd Persona pre-account claim](https://bugcrowd.com/disclosures/cfd286b4-2f63-4746-90cd-7dfdb7b497e9/account-takeover-attackers-can-take-over-coming-accounts-from-app-withpersona-com): live status Informational, P5 despite detailed researcher allegations. Use only to discuss evidence and lifecycle prerequisites; do not relabel it resolved.
- The catalog's only YesWeHack item is unrelated WAF material. No accepted YesWeHack ATO case was verified from that index. Code4rena and Immunefi accounting examples inform the business-logic skill; contract ownership is not automatically web-account takeover.
