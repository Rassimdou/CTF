# RF-005 — Time-based reset secret and “Reset Tolkien”

Source: [Aeth: unsecure time-based secret and Sandwich Attack](https://www.aeth.cc/public/Article-Reset-Tolkien/secret-time-based-article-en.html)

Researcher: Aeth
Target: Undisclosed bug-bounty perimeter
Status: Researcher states the report was accepted as Critical

## Finding

The research describes a password-reset secret generated from a time-based PHP identifier. With a controlled reset, response timing, and the target’s known email, the researcher states that a victim token could be derived well enough to reset the password and then take over the account.

The article also documents a separate, lower-impact email-confirmation observation involving predictable MongoDB ObjectID structure.

## Provenance and limits

The target and bounty program are not named. The post is a first-person research account and includes a tool release; this repository records the root cause and result without reproducing its attack code.

## Classification

Predictable token generation and side-channel timing — taxonomy C.
