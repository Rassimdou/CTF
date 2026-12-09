# Recovery and pre-account takeover sequences

These are controlled test designs. Replace symbolic actions with captured requests or application fixtures. A and B are owned accounts, with separate clients and inboxes. Read the recovery module for binding and evidence rules.

## R1 — Proof and principal disagree

Generate a reset artifact for A and establish that it works on A in a disposable control. Generate a fresh A artifact, substitute only B's principal selector at consumption, and inspect which account's credential version changes. If the token alone determines A correctly, a redundant ignored email field is not a cross-account defect. Reject any claim based only on a UI showing B's name.

## R2 — Recipient shape changes delivery

Identify actual account-selection and message-delivery inputs. In a sandbox, compare the expected scalar with a meaningful alternate representation if supported by parsing. Observe the controlled delivery sink, not a “sent” response. A positive result requires a proof for B delivered where only A has access, then a permitted consumption step showing B's authority. Do not include real addresses or run mail floods.

## R3 — Artifact crosses purpose

Obtain A's verification artifact, not a reset artifact. Present it to A's reset flow through an observed field. Check whether it performs a credential-changing action; shared token format is not enough. Repeat the opposite direction only when it tests a distinct privilege boundary. Purpose separation can live in storage or cryptographic context; a different URL alone is not a defense.

## R4 — Proof outlives an identity change

Issue a token while the recovery contact is A. Change the pending or effective contact through the normal controlled flow. Consume the old token and identify its target, destination, and resulting authority. Some tokens intentionally remain bound to the original immutable account; the finding depends on whether the caller retains authority after ownership or recovery assumptions change.

## R5 — Verification result is applied to a new value

Hold a confirmation for address A, change the pending value to controlled address B, and consume A's confirmation. Inspect the stored verified contact. Start sequentially; only investigate overlap if there is a concrete check/use race. The regression should reject the stale revision or apply the proof solely to A. Do not copy a historic timing window to another application.

## R6 — Completed recovery leaves pending access

Create an intermediate recovery or MFA transaction for B as an explicitly authorized adversary-state fixture. Complete a normal B security reset. Attempt the earlier pending transaction once and inspect new session issuance. Separate an already issued access token surviving its documented lifetime from a pending transaction newly creating authority after revocation.

## R7 — Regenerated backup codes leave old codes active

Generate backup set 1, regenerate set 2, then try one unused set-1 code within the permitted budget. Also test whether a consumed set-2 code has another effect. Preserve the ability to recover B and keep every code out of saved reports. The token's continued presence in a local page does not show server acceptance.

## R8 — Local password survives a federated claim

A pre-registers with a controlled B address but does not verify it. In B's isolated profile, simulate the legitimate owner completing the normal federated signup/claim. Test whether A's password or session still enters the account and reaches B's newly added private marker. Mere collision, blocked signup, or harmless account creation is a different outcome.

## R9 — Pending email/link operation survives owner claim

Before B takes legitimate ownership, A starts a contact-change or provider-link transaction without consuming it. After B's claim and intended credential cleanup, complete the old operation. Verify whether it adds a new A-controlled login method to B. A vulnerability requires proof that the stale operation was not authorized by the current owner state.

## R10 — Deleted identity is recreated

In a local environment, record an account ID, provider link, tokens, and pending invitation; delete through the supported process and recreate the same contact. Determine whether old artifacts map to the new account or only the old tombstone. Reused display email, a new internal ID, and an intentionally recoverable soft deletion are distinct states. Do not delete valuable user accounts for this test.

## R11 — Contact normalization collision

Use two controlled address representations whose ownership and routing you understand. Trace validation, storage, delivery, lookup, and merging independently. A useful fixture has one component treating them as different and a later component treating them as the same. Do not equate visual similarity with identical delivery or apply universal case/Unicode transformations without product context.

## R12 — Recovery assurance permits factor takeover

From a limited recovery session, attempt a test-factor enrollment or recovery-contact replacement that the product promises requires stronger proof. Observe whether a fresh A-controlled credential can authenticate as B. A properly designed recovery path may intentionally replace a lost factor after adequate independent proof; the weakness is insufficient proof at that boundary.

For every sequence keep initial authority, legitimate-owner actions, altered request, durable result, and control in the evidence ledger. Group shared causes; retain materially different prerequisites when variants need separate treatment.
