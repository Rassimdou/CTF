---
name: ato-recovery
description: Compatibility entry point for the comprehensive ato skill when explicitly using /ato-recovery for password reset, recovery, verification, or MFA assessment.
---

# ATO recovery compatibility entry point

Use [the comprehensive ATO skill](../ato/SKILL.md) and follow its workflow. For recovery-specific work, read its [recovery and identity module](../ato/references/recovery-and-identity.md). For OTP/MFA, read [factors and sessions](../ato/references/factors-and-sessions.md). The installed /ato skill provides the current cases, evidence rules, templates, and corpus search helper.

This supersedes the earlier payout-ranked playbook. Two of its claims were correctly dropped: unsupported payment/competition estimates derived from cross-mechanism comparison, and the assumption that a session cookie present at an MFA prompt is itself a bypass (it is a probe, not a finding — a pre-elevation session is normal; the bug is when it reaches a protected action).

Two others were reinstated at the operator's instruction, because they are his standing preferences rather than artefacts of that analysis:

- **Rate-limit sample floor.** No count proves a limit absent, but a small burst cannot establish absence either. See [factors and sessions](../ato/references/factors-and-sessions.md).
- **No “What I did not prove” section in a submitted report.** Scope-bounding is the triager's job. See [proof and remediation](../ato/references/proof-and-remediation.md). Internal notes still separate confirmed from unproven.

The previous file is preserved outside active skills in the personal skill-backups directory.

If the linked ATO skill is unavailable, state that the installation is incomplete and work from the user's supplied artifacts without inventing historical report evidence.
