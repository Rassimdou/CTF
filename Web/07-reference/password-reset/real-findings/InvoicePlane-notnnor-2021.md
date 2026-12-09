# RF-004 — InvoicePlane weak password recovery

Source: [notnnor: Weak Password Recovery Mechanism in InvoicePlane CRM](https://notnnor.github.io/research/2021/03/16/weak-password-recovery-mechanism-in-invoiceplane.html)

Researcher: notnnor
Published: 2021-03-16
Target: InvoicePlane 1.5.11 in the post
Identifier: [CVE-2021-29023](https://nvd.nist.gov/vuln/detail/CVE-2021-29023)

## Finding

The post describes a reset token derived from the current time and the user’s email using MD5, with no rate limiting. The response date exposed additional timing information. The researcher demonstrated that the token could be predicted and the password changed.

## Classification

Predictable token generation and missing throttling — taxonomies C and G.
