# [Action] allows [actor] to violate [business rule], causing [observed impact]

## Summary

Describe the trigger, violated rule, authoritative result, and concrete consequence.

## Affected surface and prerequisites

- Environment and endpoint or source location:
- Actor role and controlled objects:
- Required starting state:
- Business rule and its documented/observed basis:
- Validation mode: live authorized / sandbox / local test / source only

## Reproduction

1. Establish the initial state and record the valid control.
2. Perform the minimal changed sequence, including sanitized requests or commands.
3. Inspect the authoritative result and compare it with expected behavior.

## Evidence

| Measure | Before | Expected after | Observed after |
| --- | --- | --- | --- |

Include relevant operation identifiers, source lines, and asynchronous completion evidence. Redact secrets.

## Impact and limits

State the observed effect, prerequisites, affected scope, and repeatability. Clearly label unverified scaling or unavailable evidence.

## Root cause and remediation

Identify the missing business guard and its commit point. Describe a specific enforcement change and relevant neighboring behavior to preserve.

## Regression checks

Include the failing sequence, a legitimate control, and replay/concurrency or reversal checks when they explain the defect.

## Cleanup

Record reverted test state and any outstanding side effects.
