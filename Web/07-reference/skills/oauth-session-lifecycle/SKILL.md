---
name: oauth-session-lifecycle
description: Compatibility entry point for the comprehensive ato skill when working on OAuth/OIDC, SAML/SSO, JWT claims, redirect_uri or RelayState validation, token leakage, or session and revocation lifecycle.
---

# OAuth / SSO / session — merged into the ATO skill

Use [the comprehensive ATO skill](../ato/SKILL.md) and follow its workflow.

| You are working on | Read |
|---|---|
| Concepts, invariants, evidence rules | [federation and linking](../ato/references/federation-and-linking.md) |
| What to actually send, in order | [probe ladders](../ato/references/probe-ladders.md) |
| Session assurance, revocation, token types | [factors and sessions](../ato/references/factors-and-sessions.md) |
| Whether a claim is proven | [proof and remediation](../ato/references/proof-and-remediation.md) |

The relevant topics are retained in [probe ladders](../ato/references/probe-ladders.md)
and the ATO reference modules. The 2026-09-14 review corrected the old universal
redirect matrix, four-precondition OAuth rule, SAML signature-placement claims,
and conditional-write permission probe. Those old heuristics are not active
instructions. The original ladder file is preserved in skill-backups.

Two corrections were applied during the merge and are deliberate:

- A session object present at an MFA prompt is **normal**, not a bypass. The
  finding is that session reaching a protected action. Ladder 6 tests for that.
- Calling a managed IdP's permitted attribute API is **expected behaviour**, not
  ATO. The finding is the chain: provider mutation → unverified value → the
  application's own lookup selecting a different principal. Ladder 5 states this.

The pre-merge file is preserved in the personal skill-backups directory.
