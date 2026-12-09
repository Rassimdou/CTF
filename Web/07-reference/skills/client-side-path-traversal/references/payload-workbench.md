# Client-side path traversal payload workbench

Use these as controlled probes against one known client-built request. The goal is to observe a path change in the Network panel, not to spray endpoints. The [2026 eight-framework router study](https://lab.ctbb.show/research/the-dot-dot-slash-that-frameworks-hand-you) shows why path, query, and hash inputs need different encodings. Its framework matrix is a lead, not a substitute for testing the deployed version.

| Source and parser condition | Probe value for a benign `ITEM` route | What to check |
| --- | --- | --- |
| Query or hash passed directly into a request path | `../probe` | Query/hash keep literal `../` until application code uses it. |
| One router decode of a single path segment | `..%2Fprobe` or `%2E%2E%2Fprobe` | Does the route parameter become `../probe` before `fetch`? |
| Two decodes in the pipeline | `..%252Fprobe` | Does the first decode leave `%2F` and the second create `/`? |
| Backslash handling at a special-scheme URL boundary | `..%5Cprobe` | Does the router decode `\` and does the URL parser treat it as a separator? |
| Fixed suffix appended after the value | `../probe?x=` | Does the suffix move into the query rather than the pathname? Verify the final request. |

Do not assume encoded dot segments survive the browser address bar. In WHATWG URL parsing, a complete `%2e%2e` segment can normalize as `..`, while `..%2f` remains a segment until a later decode creates `/`. Test the source URL, router value, constructed request string, and wire URL as separate stages. The offline [URL workbench](../scripts/url_workbench.mjs) models a chosen number of `decodeURIComponent` passes before WHATWG URL resolution; it cannot model a target router or server.

From the repository root, run `node skills/client-side-path-traversal/scripts/url_workbench.mjs --prefix /api/items/ --suffix .json --decode 1`. Compare `--decode 0`, `1`, and `2` with the value observed at the target's request call.

## High-value chains

1. **Fixed authenticated action:** Determine the request's method, body, credentials, and CSRF header. Find an in-scope endpoint that accepts exactly those properties. A `GET` traversal does not imply a useful `POST` chain.
2. **Response-to-HTML:** Trace the traversed response to `innerHTML`, React `dangerouslySetInnerHTML`, or Svelte `{@html}`. Test with an attacker-owned benign HTML resource. The 2026 router study documents this pattern across frameworks.
3. **Open redirect or attacker-controlled resource:** Determine whether a same-origin traversed endpoint redirects the browser request and whether CSP/CORS permits the response to be consumed. Grafana's [confirmed CVE-2025-4123](https://grafana.com/blog/grafana-security-release-high-severity-security-fix-for-cve-2025-4123/) is a real example of a traversal plus redirect chain.
4. **Stored source:** If a route later uses an ID from attacker-owned JSON, upload, or shared content, test whether the victim's client fetches a path based on that ID. Doyensec's [CSPT2CSRF research](https://blog.doyensec.com/2024/07/02/cspt2csrf.html) shows why the source need not be a URL parameter.

An application-specific example is [Nuxt's CVE-2025-59414 advisory](https://github.com/nuxt/nuxt/security/advisories/GHSA-p6jq-8vc4-79f6): a serialized `__nuxt_island.key` could steer `/__nuxt_island/${key}.json` under particular prerendering and client-navigation conditions. A harmless shape probe is `{"__nuxt_island":{"key":"../../probe?x=","params":{}}}` in an attacker-controlled response that the app genuinely serializes. The vendor rated the issue low because the prerequisites are narrow and it does not directly disclose data. Check those prerequisites before spending time on the gadget.

Use one harmless destination per branch and stop when the final request cannot meet the endpoint's method, authorization, or browser-policy requirements.
