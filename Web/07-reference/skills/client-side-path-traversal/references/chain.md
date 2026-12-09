# CSPT chain worksheet

| Stage | Required observation |
| --- | --- |
| Source | Attacker can cause victim to load a route/object containing the value |
| Construction | Value becomes part of a client-generated request path |
| Normalization | Browser sends a different path than the developer intended |
| Request | Actual method, body, credentials, CSRF headers, and redirect behavior are recorded |
| Effect | Unauthorized state change, data exposure, or another verified browser effect |

Keep raw and normalized paths side by side. Try a benign endpoint first. A candidate may die because the method is fixed, the target endpoint rejects the body, CSP blocks a redirect, or the attacker cannot make the victim visit the route. Do not describe a high-impact chain until each link is reproduced.
