# RF-014 — Pre-account takeover through a loyal reset token

Source: [Bug Bounty Directory republication](https://www.bugbountydirectory.com/blogs/password-reset-token-misconfiguration-leading-to-pre-account-takeover-and-account-deletion)

Researcher: 0xMo7areb
Published: 2026-07-29
Target: Undisclosed

## Finding

The post describes three combined identity flaws: unverified signup email, reset tokens that remain valid and reusable, and unverified email changes. The researcher’s pre-ATO scenario preserved an old token after the account email changed and allowed reset, authenticated access, and account deletion.

## Provenance and limits

The directory says the article was originally published on Medium, but the linked original was unavailable or mismatched during collection. This record is therefore evidence level C and should not be treated as independently vendor-confirmed.

## Classification

Pre-ATO identity lifecycle and token reuse — taxonomies E and F.
