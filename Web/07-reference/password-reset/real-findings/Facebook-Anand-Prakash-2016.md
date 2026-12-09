# RF-002 — Facebook beta reset-code rate-limit bypass

Primary researcher post: [Anand Prakash](https://www.anandpraka.sh/2016/03/how-i-could-have-hacked-your-facebook.html)

Independent reporting: [SecurityWeek](https://www.securityweek.com/facebook-password-reset-flaw-earns-researcher-15000/)

Researcher: Anand Prakash
Reported: 2016-02-22
Target: Facebook beta reset endpoints
Reward: $15,000, as publicly reported

## Finding

The production password-reset flow limited attempts to a six-digit recovery code, but the beta endpoints did not apply the same protection. The missing rate limit made code guessing feasible and allowed the researcher to reset a controlled account without the code.

## Disclosure evidence

SecurityWeek reports that Facebook patched the issue the next day and that Prakash received the bounty. The researcher’s original blog is the primary personal source; it was unavailable during this collection, so the article is paired with independent reporting.

## Classification

Abuse resistance and recovery-code brute force — taxonomy G.
