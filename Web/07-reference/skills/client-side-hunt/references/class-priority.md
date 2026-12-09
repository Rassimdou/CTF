# Which skill to load first

Order candidates by how few other hunters will have tested the same surface, not by how familiar the class feels. The ranking below is about *contention and closure risk*, not difficulty.

## Signals that set a class's contention

| Signal | Reading |
| --- | --- |
| A standard training lab exists for it | Every hunter who finished that course has tested it on this target |
| The public technique predates the program's launch | The easy instances were filed years ago |
| The class appears in the program's excluded or capped list | Even a correct finding closes informative |
| The finding is an **authorization** boundary | Harder to duplicate, and rated on what the attacker reaches rather than on class |
| The technique was published in the last 12–24 months | Most hunters have not added it to their loop yet |

## Load order

**First — recent, authorization-shaped, no standard lab.** These are the surfaces where a correct finding is least likely to already be in the queue.

| Skill | Why it is uncontended |
| --- | --- |
| [`client-side-path-traversal`](../../client-side-path-traversal/SKILL.md) | The technique's framing is recent and the finding is authorization: a fixed method and body reaching an endpoint the account should not hit. Vendor-confirmed bounty precedent exists. |
| [`cookie-scope-boundaries`](../../cookie-scope-boundaries/SKILL.md) | Most hunters read cookie flags as a configuration checklist rather than testing whether a sibling can write them. The finding is authorization: which host decides who the victim is. |
| [`browser-channel-hijack`](../../browser-channel-hijack/SKILL.md) | Named-window collision and transferred-port binding are barely in circulation. OAuth code and PKCE binding are authorization questions. |
| [`web-message-boundaries`](../../web-message-boundaries/SKILL.md) — sequence branch | Origin checks are well hunted; recombining separately-allowed message types to recreate a guarded operation is not. |
| [`service-worker-boundaries`](../../service-worker-boundaries/SKILL.md) — request-policy and cache-crossing branches | Registration steering is rare in practice; a worker rewriting credential or cache policy on a matched route is the part with authorization impact. |

**Second — real classes, heavier contention.** Worth testing once the first tier is exhausted on this target, and worth framing by the boundary crossed rather than by the class name.

[`client-navigation-boundaries`](../../client-navigation-boundaries/SKILL.md) · [`css-injection`](../../css-injection/SKILL.md) · [`csp-bypass-validation`](../../csp-bypass-validation/SKILL.md) · [`browser-state-leaks`](../../browser-state-leaks/SKILL.md)

Redirect and framing findings are frequently excluded or capped outright; read the program's list before spending a session. An XS-Leak is low contention but also low acceptance — carry it only with a stable A/B table and an exact stated predicate.

**Third — heavily trained ground.** [`dom-xss`](../../dom-xss/SKILL.md) and [`prototype-and-clobbering`](../../prototype-and-clobbering/SKILL.md) and the CORS and clickjacking branches of [`cross-origin-browser-actions`](../../cross-origin-browser-actions/SKILL.md). These still pay when the sink is genuinely novel or the chain crosses users — the distinguishing factor is the *mechanism*, so the title has to name it. A generic instance of any of these is the most duplicated report class in client-side hunting.

**Fourth — [`client-parser-zero-day`](../../client-parser-zero-day/SKILL.md).** A library flaw is not a target finding until the deployed build, call site, and victim journey all line up, and a library under active maintainer audit is being examined by its own authors while you work. Reach for it when a target's pipeline is unusual enough that the deployed configuration is the finding, not the library.

## Before committing a session

Check the program's scope page for the exclusion that applies to your chosen class, and decide the [scope pre-rebuttal](../../validate-client-finding/references/h1-report.md#the-scope-pre-rebuttal) before testing rather than after drafting. If you cannot write four independent reasons the exclusion does not apply, the class is the wrong one for this program.
