---
name: validate-client-finding
description: Triage a suspected client-side bug into a reproducible bug bounty report with attacker control, victim trigger, browser evidence, impact, and explicit limitations.
---

# Validate a client-side finding

Reproduce from a clean browser profile or fresh session with real defenses enabled. Use an attacker-controlled link, origin, or object and a separate victim-role account. Confirm the attacker controls each necessary input, the victim can reach the flow, and the claimed effect appears without manual console changes. Preserve both a clean baseline and an attack run.

Write the chain as `attacker capability → delivery → browser transformation → trust boundary → observable effect`. Keep the exact method, URL, origin, browser build, CSP and response behavior, prerequisite roles, and user actions. If any link is hypothetical, label it as such and lower the claim. Scanner output and a stack trace are supporting evidence, not the outcome.

Choose impact from what the proof demonstrates with your own accounts. Explain what data or action crossed the boundary and why the attacker could not do it directly. Distinguish a valid primitive from a reportable exploit; do not overstate severity from the vulnerability class. For responsible disclosure, avoid collecting third-party data and comply with the program's scope and automation limits.

Apply the [triage gates](references/triage-gates.md) before assigning severity or drafting. Use the [report template](../../templates/finding.md). Review [case studies](../../research/CASE_STUDIES.md) for examples of complete chains and material limitations.
