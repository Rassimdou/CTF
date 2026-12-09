# Cookie scope workbench

## Map before you write

| Record for every trusted cookie | Why it decides the branch |
| --- | --- |
| Name and any `__Host-` / `__Secure-` prefix | `__Host-` forbids `Domain` and pins `Path=/`, so a sibling cannot write it. Its absence is the precondition for everything below. |
| `Domain` present or absent | Absent means host-only: only that exact host sends it. Present means every subdomain does. |
| `Path` | A more specific path sorts **earlier** in the `Cookie` header, which is how a shadow wins without replacing anything. |
| `Secure`, `HttpOnly` | `Secure` keeps an `http://` sibling from overwriting it. `HttpOnly` blocks script reads, not script **writes** from a sibling via `Set-Cookie`. |
| `SameSite`, `Partitioned` | `SameSite` is site-scoped, so siblings are same-site regardless of value. `Partitioned` splits the jar per top-level site and can remove the shared surface. |
| What the server does with it | Session identity, CSRF token, tenant selector, locale, feature flag, cart id — the ones that change an authorization decision are the targets. |

Confirm the registrable domain against the [Public Suffix List](https://publicsuffix.org/). On a multi-tenant platform this is the whole question: if tenant sites sit under a suffix that is **not** listed, one tenant can set cookies for every other tenant. If it is listed, the browser blocks it and the branch is closed.

## Branch 1 — shadowing a trusted cookie

Prerequisites: a cookie the server trusts, with no `__Host-` prefix, and a sibling host you can set a response header or run script on.

```
Set-Cookie: session=ATTACKER_VALUE; Domain=example.test; Path=/admin; Secure
```

Then have the victim browser load the real application path. Both cookies travel in one header:

```
Cookie: session=ATTACKER_VALUE; session=VICTIM_VALUE
```

The `Cookie` header carries no domain or path per cookie, so the application cannot distinguish them and typically reads whichever it parses first. Record which value the server honored — echo it back through a benign endpoint that reflects your own account state. If the server honors the victim's cookie every time, note the parse order you observed and close the branch rather than retrying blindly.

Path choice decides whether you win. `Path=/` merely adds a second cookie, and if the victim's was created first it still sorts first, so a first-wins parser keeps reading the legitimate value. A deeper `Path` matching the target route sorts **earlier** than `/`, so the sibling's value is read on that route while the victim's session keeps working everywhere else — selective, and quieter.

Verified in the repository's [cookie scope lab](../../../labs/cookie_scope_lab.py) on Chromium 151.0.7922.173 Arch Linux: `Path=/` produced `session=VICTIM; session=ATTACKER` and the app honored `VICTIM`; `Path=/whoami` moved the sibling's value first and the app honored `ATTACKER`. Confirm the ordering your target's browser and parser actually produce; do not assume either result.

## Branch 2 — the missing prefix as the finding

If the session cookie lacks `__Host-` and a writable sibling exists, the gap **is** the finding, but only with branch 1 demonstrated. Record the exact `Set-Cookie` the application emits, the sibling you wrote from, and the honored value. A configuration observation with no writable sibling is a hardening note; do not file it as an authorization bug.

## Branch 3 — fixation and CSRF-token pinning

Set a known value before the victim authenticates, then check whether the server adopts it rather than issuing a fresh one on login. Separately, if the anti-CSRF token lives in a cookie and is compared against a form field, a sibling that controls **both** halves defeats double-submit entirely. Prove it with one harmless state change on your own account, and capture the pre-login and post-login `Set-Cookie` responses side by side.

## Branch 4 — eviction (gated)

⚠ Do not run this without written permission. Forcing the jar past its limit is a volume technique and reads as resource exhaustion.

[RFC 6265bis](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis) lets a user agent cap cookies per domain at an "implementation-defined upper bound (such as 50 cookies)" and defines the eviction priority order. A sibling writing many cookies can therefore push out a legitimate one. If the program permits it, establish the browser's actual limit on your own domain first, use the smallest count that reproduces, and report the **authorization consequence** — what the application does once the trusted cookie is gone — not the flooding itself.

## Parsing edges worth one probe each

The server's cookie parser is a second surface once you can write cookie *values*. Both of these are published techniques with narrow preconditions; confirm the deployed parser rather than assuming:

- **Cookie sandwich** — quoting and continuation behavior in a legacy parser can make it read across cookie boundaries and return values script should not see ([PortSwigger](https://portswigger.net/research/stealing-httponly-cookies-with-the-cookie-sandwich-technique)).
- **`$Version` handling** — a parser honoring RFC 2109 syntax can be steered into a different interpretation than the gateway in front of it ([PortSwigger](https://portswigger.net/research/bypassing-wafs-with-the-phantom-version-cookie)).

## Evidence that closes the finding

| Capture | Shows |
| --- | --- |
| The `Set-Cookie` you emitted from the sibling, with its host | Attacker write, and which scope it claimed |
| One request containing both cookies, verbatim | The ambiguity the application cannot resolve |
| The server response naming the honored value | That the server acted on the attacker's cookie, not merely stored it |
| The resulting own-account state change | Impact, in the victim's session |
| A control run from a host with no write access | That the sibling, not the payload, is the cause |

Name the two hosts and their trust levels in the report title. The claim is that one host is permitted to decide who another host's user is.
