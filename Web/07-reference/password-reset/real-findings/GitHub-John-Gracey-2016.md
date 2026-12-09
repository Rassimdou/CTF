# RF-001 — GitHub password-reset emails delivered to the wrong address

Source: [GitHub Bug Bounty researcher record](https://bounty.github.com/researchers/jagracey.html)

Researcher: John Gracey, @jagracey
Reported: 2016-07-05
Target: GitHub.com
Reward record: 2,500 points

## Finding

GitHub’s recovery lookup normalized email addresses before associating the reset token with the delivery address. Under the provider and Unicode-local-part conditions described by GitHub, an attacker could claim a Unicode address that normalized to another account’s address and receive the wrong user’s reset token.

## Fix recorded by GitHub

GitHub states that it changed the flow so the address stored in the database matches the address that initiated the reset, ensuring token generation and delivery use the same identity value.

## Classification

Email canonicalization and token-to-address binding — taxonomy D/F.
