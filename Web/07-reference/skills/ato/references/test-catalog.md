# Account-control test selection

These are hypotheses for observed surfaces, not findings or permission to execute.
For each selected row, record actor authority, initial state, artifact provenance,
one changed variable, valid/denial controls, resulting immutable principal and
protected capability, cleanup, and outcome. Mark not-applicable and untested
separately. A passing control does not clear the entire surface.

| ID | Surface and failed invariant to investigate | Discriminating oracle / common confound | Module |
| --- | --- | --- | --- |
| REC-01 | Reset proof bound to a different principal | Changed credential version and fresh identity; ignored selector is not a defect | recovery-sequences R1 |
| REC-02 | Recipient representation broadens delivery | Controlled message sink and proof's real principal; sent response is insufficient | recovery-sequences R2 |
| REC-03 | Verification token authorizes reset | Credential-changing capability, not shared token syntax | recovery-sequences R3 |
| REC-04 | Stale contact proof grants unintended authority | Account revision and consumed destination; intentional immutable binding may be correct | recovery-sequences R4 |
| REC-05 | Old verification applies to replacement contact | Stored verified value, not client label | recovery-sequences R5 |
| REC-06 | Pending recovery survives security reset | New authority after promised revocation, not just old token expiry | recovery-sequences R6 |
| REC-07 | Regenerated backup set leaves old codes usable | Actual authorization from old unused code | recovery-sequences R7 |
| REC-08 | Email-only normalization selects another user | Stable identity and understood controlled mail routing | recovery-sequences R11 |
| PRE-01 | Local password survives legitimate federated claim | Owner-created private marker reachable from old password | recovery-sequences R8 |
| PRE-02 | Pre-claim session remains authorized | Same protected owner state after claim; not merely account reservation | recovery-sequences R8 |
| PRE-03 | Pending contact/link operation survives owner claim | New unauthorized credential after current-owner transition | recovery-sequences R9 |
| PRE-04 | Deleted/recreated identity inherits old artifacts | New immutable identity reached by old proof | recovery-sequences R10 |
| MFA-01 | Pre-factor credential reaches protected action | Assurance-gated private read, not existence of a cookie | factors-and-sessions |
| MFA-02 | Challenge consumed under wrong principal or purpose | Actual protected effect; random rejection tests little | factors-and-sessions |
| MFA-03 | Recovery session enrolls stronger credential without required proof | Fresh credential authentication; intentional adequate recovery may be valid | recovery-sequences R12 |
| MFA-04 | Attempt accounting differs across observed routes | Bounded count/time/state evidence, not unlimited-guess claims | factors-and-sessions |
| MFA-05 | Remembered device crosses user or security reset | Device trust and actual assurance, respecting product policy | factors-and-sessions |
| WEB-01 | Registration ceremony attaches key to wrong account | Stored credential owner plus fresh login | passkeys-and-device-auth |
| WEB-02 | Required user verification is not enforced | Authentic UV=0 assertion and protected capability; retain physical-access model | passkeys-and-device-auth |
| WEB-03 | Origin/RP context violates configured policy | Authentic fixture; allowed related origins are not automatically defective | passkeys-and-device-auth |
| WEB-04 | Credential selector and user handle disagree | Principal selected from authenticated credential ownership | passkeys-and-device-auth |
| WEB-05 | Unauthorized factor removal | Persisted removal; disruption does not prove authentication | passkeys-and-device-auth |
| DEV-01 | Device approval applies to wrong pending transaction | Approving principal and receiving device; intentional approval is expected | passkeys-and-device-auth |
| DEV-02 | Denied/expired pairing becomes authorized | Terminal transaction state and issued capability | passkeys-and-device-auth |
| OAU-01 | Wrong/missing verifier accepted for challenge-bound code | Completed exchange on fresh authentic codes | probe-ladders 3 |
| OAU-02 | Authorization code reused or wrongly expired | New effective authority, accounting for documented retry and cleanup | probe-ladders 3 |
| OAU-03 | Redirect chain exposes redeemable artifact | Actual navigation, acquisition, exchange, target capability | probe-ladders 2–3 |
| OAU-04 | Linking trusts unverified mutable email over provider subject | Existing immutable account gains unauthorized login method | federation-and-linking |
| OAU-05 | Login transaction crosses browser/client context | Actual login-CSRF/account-confusion effect; not automatic target ATO | federation-and-linking |
| TOK-01 | Authentic wrong-audience token accepted | Target policy and effective privileges; not all sibling tokens are equivalent | jwt-and-token-validation |
| TOK-02 | Wrong issuer/purpose/tenant shares trust | Valid signed fixture isolating that binding | jwt-and-token-validation |
| TOK-03 | Key/algorithm selected from untrusted input | Reachable configured verifier and local test key | jwt-and-token-validation |
| TOK-04 | Sender constraint can be bypassed | Authentic bound token with wrong owned key at actual protected action | jwt-and-token-validation |
| SAM-01 | Consumer uses identity outside signed scope | Exact verified versus consumed node; signed Response may suffice | saml-validation |
| SAM-02 | Signed context/time/replay violation | Authentic fixture and actual resulting principal | saml-validation |
| SAM-03 | Unauthorized caller changes trusted IdP configuration | Durable trust change beyond caller's administrative authority | saml-validation |
| SAM-04 | JIT provisioning maps claims into unintended privilege | Created identity, effective role, prerequisites | saml-validation |
| CRS-01 | SCIM tenant authority writes global recovery identity | Actual global recovery effect, admin/domain prerequisites | cross-service-authority |
| CRS-02 | Billing/support/import fields become trusted recovery contact | Every writer-to-consumer edge, not a cosmetic contact change | cross-service-authority |
| CRS-03 | Invite/merge/transfer grants existing global ownership | New identity authority rather than intended membership | cross-service-authority |
| NAT-01 | Native callback intercepted and artifact redeemable | Controlled competing app, platform/version, PKCE, resulting scope | mobile-desktop-auth |
| NAT-02 | Packaged/logged credential grants unintended authority | Owned fixture read; public client identifier is not a secret | mobile-desktop-auth |
| BRO-01 | Browser injection/CSRF reaches account-control operation | Complete scoped chain and actual required interaction | browser-boundary-chains |
| BRO-02 | Navigation/analytics leaks authentication capability | Controlled sink plus usable artifact, not merely a URL | browser-boundary-chains |
| LIF-01 | Revocation misses token family or alternate consumer | Protected access beyond actual promised window | races-and-lifecycle |
| LIF-02 | Concurrent token consumption creates unintended branches | Persisted independently usable branches; benign retry differs | races-and-lifecycle |
| LIF-03 | Concurrent wrong guesses undercount attempts | Counter invariant; no implied correct OTP or session | races-and-lifecycle |
| LIF-04 | Membership removal leaves unauthorized tenant authority | Removed actor's capability, not merely valid global login | races-and-lifecycle |
| ALT-01 | Alternate observed route omits required assurance | Same principal/action/state across routes and guard at commit | attack-surface-mapping |

Module names refer to sibling Markdown references linked by [SKILL.md](../SKILL.md).
Select a small meaningful set per reachable transition. Extend the catalog when
the authority graph reveals a new invariant; do not treat these 49 rows as
exhaustive or demand traffic for every row.
