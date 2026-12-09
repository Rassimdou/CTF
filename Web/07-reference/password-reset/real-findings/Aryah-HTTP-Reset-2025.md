# RF-015 — Password-reset token sent over HTTP

Source: [Aryah: Simple Yet Rewarding](https://medium.com/@aryampillai/simple-yet-rewarding-password-reset-token-sent-over-http-c4f162f0835c)

Researcher: Aryah
Published: 2025-05-07
Target: Undisclosed bounty program

## Finding

The researcher reports that the reset link used HTTP instead of HTTPS. A network attacker able to observe the traffic could capture the reset token and use it to change the password.

## Provenance and limits

The post says the report was paid as a P4, but names neither the program nor a public advisory. It is retained as a self-reported finding, not as independently verified vendor evidence.

## Classification

Transport security and token confidentiality — taxonomy B.
