# Manual GraphQL hunting checklist

Reusable worksheet for authorized bug bounty testing. Prepared 22 October 2026.

Use a browser, DevTools, Burp Repeater or Caido Replay, and local notes. No AI agents or automated scanning are required. A local GraphQL client is optional.

No checklist guarantees a finding or fits every program unchanged. Apply the program policy first. The entries below describe test hypotheses, not findings about a target.

For each entry, record one of: **untested**, **tested — no issue observed**, **lead — needs proof**, **confirmed**, **not applicable**, or **skipped — policy/access**. A tick means the check was addressed and documented, not that a vulnerability exists.

## 1. Record the program boundary

- [ ] Save the policy URL, date reviewed, exact in-scope hosts and paths, and any API or mobile scope restrictions.
- [ ] Record excluded vulnerability classes, severity caps, request limits, identification headers, and test-account rules.
- [ ] Check whether related API hosts, staging systems, upload services, WebSocket URLs, and subgraphs are independently in scope. A link or redirect does not grant scope.
- [ ] Use only permitted test accounts, organizations, and records. Two accounts are normally sufficient for ownership comparisons; create no account fleet.
- [ ] Mark destructive actions, financial actions, third-party notifications, and restricted features as skipped unless there is an authorized, controlled way to test them.
- [ ] Exclude resource-exhaustion tests, deep recursion attacks, large batches, credential brute force, social engineering, and collection of other users' data.

Program notes:

```text
Program / policy URL:
Reviewed on:
Allowed hosts and paths:
Excluded classes / class severity caps:
Request limits / required headers:
Permitted accounts and organizations:
Allowed test operations / cleanup method:
```

## 2. Learn the application through normal use

- [ ] Browse as a normal user with interception enabled. Exercise your own profile, records, search, sharing, membership, uploads, and other permitted features.
- [ ] Capture a known-working request and response for each important workflow before modifying anything.
- [ ] Record the actual GraphQL URL, HTTP method, content type, operation name, variables, and authentication mechanism.
- [ ] Record tenant context: cookies, headers, organization selectors, variables, and object ownership.
- [ ] Note how authorization is meant to work using documentation, visible role descriptions, privacy settings, and sharing configuration. A hidden UI button alone is not proof of a security boundary.
- [ ] Identify valuable objects and actions: private documents, messages, exports, team settings, integrations, and account changes that actually exist in this application.
- [ ] Keep account A and account B in separate browser profiles. Confirm the active identity using a legitimate account-details operation before comparisons.

Create an operation inventory:

| Operation | Kind | Object / owner | Inputs | Sensitive outputs or action | Expected permission | Evidence ID |
|---|---|---|---|---|---|---|
| Captured name | Query / mutation / subscription | Your test record | Observed variables | Observed behavior | Documented or verified rule | Request reference |

## 3. Map only the schema you can establish

- [ ] Start with captured traffic and published API documentation; do not assume the endpoint is named `/graphql`.
- [ ] When endpoint discovery is permitted and necessary, manually check a small set of relevant candidates, guided by observed client code or documentation.
- [ ] Confirm GraphQL using a valid captured operation, or a minimal `query { __typename }` probe where supported. The latter returning metadata is not a finding.
- [ ] If permitted, inspect introspection to identify queries, mutations, input types, object relationships, interfaces, unions, and deprecated fields.
- [ ] If introspection is disabled, read the application's delivered JavaScript and authorized source maps for operation documents, `operationName`, `gql`, and persisted-operation references.
- [ ] Use small, evidence-led validation-error checks to clarify an observed field or type. Do not brute-force field names or dump sensitive data.
- [ ] Record where IDs, cursors, tenant identifiers, and object references originate. Reuse IDs from your controlled accounts.
- [ ] Mark unknown schema areas as unknown. Do not invent operations, argument names, types, or library versions.

Schema discovery is reconnaissance. Introspection, field suggestions, an exposed GraphQL IDE, or a schema response alone do not establish unauthorized access.

## 4. Establish the authorization comparison

Choose a private object owned by A. Put a unique, harmless marker in it using an ordinary permitted workflow. Have B create its own equivalent object. Both accounts belong to you.

| Requester | Requested object | Expected result, after verifying the product's permission model |
|---|---|---|
| A | A's object | Authorized baseline succeeds |
| B | B's object | Authorized baseline succeeds |
| B | A's private object, with no sharing relationship | Protected access denied |
| No session | A's private object | Denied unless intentionally public |
| A lower role you control | A restricted action in its organization | Denied if that role lacks the permission |

- [ ] First capture A's legitimate request for A's object.
- [ ] Replay that request with B's complete session/context while keeping the target object fixed. Remove all leftover A credentials, not just its bearer token.
- [ ] Separately, start with B's working request and change only the target reference from B's object to A's object. Avoid combining identity and argument changes in the same comparison.
- [ ] Where a tenant selector is required, make each selector change a separate documented test. Show which context the server accepted.
- [ ] Evaluate the full response, including both `data` and `errors`. HTTP 200 is not an authorization result; partial data can coexist with errors.
- [ ] Prove disclosure with the controlled marker or a minimal protected field. Do not fetch whole datasets.
- [ ] For a write test, use a harmless, reversible field on your disposable record, then verify the stored result through A's legitimate view.

Permission decisions apply to the requested data and action, not simply the endpoint. See the [GraphQL authorization guidance](https://graphql.org/learn/authorization/).

## 5. Repeat the comparison across access paths

These are structural patterns, not guaranteed schema field names. Test only supported paths and operations.

- [ ] Direct object lookup: query A's controlled private object by its observed ID while authenticated as B.
- [ ] Collections and search: check owner, organization, filter, and pagination inputs using only the controlled records. Use the smallest useful page size.
- [ ] Nested relationships: compare direct lookup with another path to the same object. Test related objects, attachments, authors, or exports individually where present.
- [ ] Field authorization: check whether a role allowed to see an object is also allowed to see each selected sensitive field. Request only the fields necessary for proof.
- [ ] Global object lookup: where `node` or equivalent exists, compare its behavior with the type-specific lookup for the same controlled object.
- [ ] Interfaces and unions: request the same protected fields through supported inline fragments and compare the actual returned data.
- [ ] Read and write separately: authorization on a query does not establish authorization on its related mutations.
- [ ] Mutation references: independently check target IDs, parent IDs, owner IDs, tenant IDs, and attachment/member references that actually appear in the input schema.
- [ ] Mutation outputs: check the returned object and nested fields as well as the side effect. An allowed update can still return a field the caller should not receive.
- [ ] Sharing and exports: verify the configured audience using your controlled accounts and records.

Opaque IDs are not permissions. Do not assume every ID is base64 or enumerable. Document how an attacker obtains a usable identifier through an available workflow; discovering an ID alone does not prove a missing permission check. The [global object identification documentation](https://graphql.org/learn/global-object-identification/) explains the lookup pattern.

## 6. Check state changes and credential scope

- [ ] If supported, give B access to A's object, verify it works, revoke that access, then replay the previously successful protected operation.
- [ ] Compare before and after a controlled role downgrade, organization removal, transfer, or privacy change that the application actually supports. Pick the relevant transition rather than testing every hypothetical state.
- [ ] Respect documented revocation delays and sharing rules. Record elapsed time instead of assuming immediate invalidation is promised.
- [ ] For your own restricted API token, compare a permitted read with a controlled action outside its documented token scope.
- [ ] Compare REST and GraphQL access to the same object/action only when both APIs are in scope and their permission models are equivalent.
- [ ] Check old and new client operations only when both were observed and are authorized for testing.
- [ ] Verify the relevant post-logout or post-revocation behavior against the product's actual guarantees. A token remaining valid is not automatically a vulnerability.

The proof is a protected action or private field still accessible after the relevant permission or scope has been removed.

## 7. Check GraphQL-specific representations at small size

Skip anything prohibited by the program. These checks look for inconsistent authorization, not throughput or exhaustion.

- [ ] If aliases are accepted, compare a protected selection alone and under one alias. At most two small selections are enough to check a mixed allowed/denied case.
- [ ] Compare the same selection inline and in a named or inline fragment.
- [ ] If JSON-array batching is supported and permitted, compare two small operations individually and together: one allowed and one denied. Batching support itself is not a finding.
- [ ] If documents with multiple named operations are supported, select each explicitly with `operationName`. Verify that the selected operation receives the same permission checks it receives alone.
- [ ] Where GET, POST, or another documented request encoding is accepted, compare authorization for the same controlled read. Test state changes only with a harmless, authorized action.
- [ ] If client-name, tenant, or role-related headers were observed, check whether changing one changes access to protected data. A client label must not be treated as proof of privilege.

Aliases and fragments do not grant permissions by themselves. Keep the object and intended action constant while changing representation. See [PortSwigger's GraphQL testing material](https://portswigger.net/web-security/graphql) and the [GraphQL HTTP guidance](https://graphql.org/learn/serving-over-http/).

## 8. Apply these only when the architecture exists

**Persisted operations**

- [ ] Record the observed operation ID/hash, variables, and any full-document fallback.
- [ ] Determine whether persistence is a performance feature or an explicitly configured operation allowlist.
- [ ] Check authorization when replaying a known persisted operation as another controlled account.
- [ ] If an actual allowlist is part of the security boundary, compare accepted and rejected documents using a harmless operation; an accepted arbitrary document still needs demonstrated security impact.

Apollo's [automatic persisted queries](https://www.apollographql.com/docs/apollo-server/performance/apq) and [persisted-query safelisting](https://www.apollographql.com/docs/graphos/routing/security/persisted-queries) are different configurations. Do not assume hash-based requests imply an allowlist.

**Subscriptions**

- [ ] Capture the real subscription transport, authentication handshake, and object/channel variables.
- [ ] Subscribe as B to a controlled private A object/channel, trigger one harmless event as A, and check whether B receives protected contents.
- [ ] If relevant and permitted, compare delivery after removing B's access, using one controlled event.
- [ ] Distinguish connection acceptance, subscription acknowledgement, and heartbeat messages from protected event delivery.

**Federation**

- [ ] Verify each gateway or subgraph host is explicitly in scope before contacting it.
- [ ] If observed, compare ordinary lookup with `_entities` lookup for your controlled object under the same unauthorized identity.
- [ ] Check the actual authorization result on an accessible subgraph; do not infer missing authorization merely from reachability or `_service` schema output.

The [Apollo subgraph specification](https://www.apollographql.com/docs/graphos/schema-design/federated-schemas/reference/subgraph-spec) documents these federation fields.

## 9. Follow inputs to their real behavior

GraphQL types validate structure; they do not establish that every resolver's database query, URL fetch, file operation, or rendered output is safe. Choose tests from observed behavior and the policy.

- [ ] Database-backed filters/search: make one small input change at a time and compare meaningful behavior. A parser error or HTTP 500 alone is not injection proof. Avoid delay payloads and bulk extraction.
- [ ] URL-taking features: if callback testing is permitted, use a URL on a server you control and distinguish server-side fetching from the browser's request. A callback alone does not establish access to private resources.
- [ ] File paths/uploads: use benign files and controlled records. Check ownership and download permissions; do not overwrite application files.
- [ ] Text rendered elsewhere: trace a unique harmless marker into the actual UI context, then use the class-specific proof required by the program. Reflection or GraphQL storage alone does not establish XSS.
- [ ] Business rules: on disposable records, check whether a mutation bypasses an actual workflow restriction such as an approval step, ownership check, or documented role requirement.
- [ ] CSRF: where cookie authentication and accepted request formats make it relevant, prove a harmless protected change from a separate origin in a real browser. Record user interaction, cookie behavior, and the before/after state.
- [ ] CORS: verify whether a separate browser origin can actually read a protected response using the victim test account's normal authentication model. An `Access-Control-Allow-Origin` header alone is insufficient.
- [ ] Response caching: compare your A and B responses through separate clean sessions. Confirm any account mix-up with a private marker and distinguish server behavior from browser/client caching. Do not poison shared production caches.

The [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html) provides additional implementation context for input handling and access control.

## 10. Close each lead with evidence

- [ ] State the exact actor, prerequisite, action, object, and permission boundary.
- [ ] Preserve a successful authorized baseline, the modified request, the observed response, and a relevant denied/control result where available.
- [ ] For disclosure, show the minimum protected marker. For a write, verify persistence; for a subscription, capture the protected event. Do not infer success from status or a success flag alone.
- [ ] Reproduce with fresh sessions and documented setup so another tester can follow it without private context.
- [ ] Separate UI visibility, public data, intentional sharing, metadata discovery, and true unauthorized access.
- [ ] Record how required IDs and prerequisites are obtained. Do not assume a secret token can be guessed.
- [ ] Keep one root cause and its demonstrated effects together. Do not merge unrelated observations into a larger claim.
- [ ] Limit impact and severity to verified behavior and the program's class cap. Do not promise account takeover, bulk exposure, or higher privileges without proof.
- [ ] Preserve evidence and restore your controlled records through normal authorized workflows. Do not delete logs.
- [ ] If proof is missing, retain the observation as a lead. If no issue was observed, record that limited result without calling the whole application secure.

Evidence note:

```text
Hypothesis:
Policy / permission rule:
Actor and credentials used:
Controlled object and marker:
How the object ID was obtained:
Authorized baseline request/result:
Single changed identity/input/representation:
Actual response or verified state change:
Relevant control result:
Repeatability / timing:
Demonstrated impact:
Evidence filenames / request references:
Cleanup:
Unresolved questions:
```

## 11. Keep a coverage ledger

| Operation / field path | Identity / role / tenant | Object / state | Test | Expected | Observed | Evidence | Status / next step |
|---|---|---|---|---|---|---|---|
| Captured path | Controlled B | Controlled A, private | Ownership comparison | Denied | Fill after testing | Request reference | Untested |

Prioritize private-object reads, sensitive fields, permitted reversible mutations, nested access paths, and revoked membership. Then cover the conditional architecture features actually present.

When a lead stalls, write the missing fact or next discriminating test and switch to another untested operation. Do not repeat equivalent requests without a new hypothesis.

The reusable loop is: **observe → establish a working baseline → change one thing → compare → verify the effect → record**.
