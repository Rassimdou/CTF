---
name: graphql-authz
description: Deep specialization in GraphQL authorization bypass — the nine authz surfaces GraphQL has that REST does not (resolver-level, subscriptions, batching, aliases, fragments, persisted queries, federation, mutations-vs-queries, node/global-id), five methods to recover a schema when introspection is disabled, the two-account diff methodology, what is working-as-intended versus reportable, and how to frame the finding for 3.3x the payout. Use whenever a target exposes a /graphql, /anvil/api, AppSync, Apollo, Hasura, or Relay endpoint; when testing field or object authorization; when introspection is blocked; or when deciding if a GraphQL behaviour is a real finding.
---

# GRAPHQL AUTHORIZATION — the specialist file

GraphQL's authz model is the bug. In REST, one route = one guard, and a
framework can enforce it centrally. In GraphQL **one HTTP route fans out to
hundreds of resolvers, and each resolver is individually responsible for its own
authorization.** The guard is not missing by accident — it is missing because
there are 400 places to put it and the developer put it in 390.

That asymmetry is why this class survives automation: a scanner sees one `200 OK`
on one URL. The authz decision happens three layers below that.

**Frame every finding here as `Improper Authorization`, never as `IDOR`.**
Measured across 11,338 disclosed reports: identical bug family, `Improper
Authorization` median **$1,840** vs `IDOR` median **$560**. See `paid-reality`.

---

## PART 1 — THE NINE AUTHZ SURFACES

REST has one. GraphQL has nine. Test each one separately — a guard on one does
not imply a guard on the others. **This is the core of the specialization.**

### 1. Resolver-level (the classic)
Auth enforced on the top-level query, absent on nested resolvers.
```graphql
{ me { id } }                       # guarded
{ order(id:"123") { buyer { email } } }   # buyer resolver never checks
```
**Probe:** walk every nested object off an object you legitimately own. The
deeper the nesting, the likelier the check is absent.

### 2. Mutations vs queries
Teams guard read paths and forget write paths, or vice versa. Write is worth
far more (`paid-reality`: write/delete across a tenant = the top of the range).
> **Adevinta, live:** `Mutation.deleteAd` executes unauthenticated while sibling
> `sendMessage` returns 401. That is this exact seam. Close it with **your own
> throwaway ad — never a third party's.**

### 3. Subscriptions
Subscriptions register over WebSocket through a *different* code path than
queries. Authz is frequently applied at the HTTP layer and never on the socket.
> **PDQ:** your submitted finding was exactly this (tenant authz missing at
> subscription registration). It came back duplicate — but the *class* is proven
> and transfers to every other Apollo/Hasura target in the estate.

**Probe:** take any subscription, register it with a second tenant's id. Also
try registering over `graphql-ws` when the app uses `subscriptions-transport-ws`
— error middleware is mounted per transport (see `technique_transport_error_masking`).

### 4. Batching
Array-form requests `[{query:...},{query:...}]` are often authorized once for
the batch, or rate-limited once. Also defeats per-operation guards.
```json
[{"query":"{me{id}}"},{"query":"{admin{secrets}}"}]
```

### 5. Aliases
The same field 100× in one document under different aliases — bypasses
per-operation rate limits and sometimes per-field authz counters.
```graphql
{ a:user(id:1){email} b:user(id:2){email} c:user(id:3){email} }
```

### 6. Fragments / inline fragments
Authz applied to the named type but not through an interface or union.
```graphql
{ node(id:"...") { ... on PrivateDocument { contents } } }
```

### 7. Persisted queries / allowlists
The allowlist *is* the control. Break the allowlist and the whole schema opens.
> **MediaMarktSaturn, confirmed:** `apollographql-client-name:
> consumer-app-android` makes the server execute arbitrary documents that
> `pwa-client-pqm` rejects with `no manifest found`. Positive + negative control
> captured. ⚠️ On its own this is a **control bypass, not impact** —
> `{__typename}` proves nothing. It is worth Low until chained to an authz
> finding on one of the 57 identity-bearing ops.

Also try: APQ hash mismatch (`sha256Hash` of a document you supply), and sending
both `query` and `extensions.persistedQuery` — servers differ on which wins.

### 8. Federation / gateway
The gateway authenticates; subgraphs trust the gateway blindly. If a subgraph is
directly reachable, it has **no authz at all**. Look for `_service`, `_entities`.
```graphql
{ _entities(representations:[{__typename:"User",id:"victim"}]) { ... on User { email } } }
```
`_entities` is the single highest-value probe in federated estates — it is
designed to fetch any object by type+id, and it is meant to be gateway-only.

### 9. Global object IDs (`node`/Relay)
`node(id:)` takes an opaque global id that is usually just
`base64("Type:id")`. It resolves *any* type through one field, so it routes
around per-type guards.
```
echo -n 'User:456' | base64   →  VXNlcjo0NTY=
{ node(id:"VXNlcjo0NTY="){ ... on User { email } } }
```

---

## PART 2 — SCHEMA RECOVERY WHEN INTROSPECTION IS DISABLED

`INTROSPECTION_DISABLED` is not a wall. Five methods, cheapest first:

1. **Client bundles.** The app must know the schema to query it. Pull every JS
   bundle, grep for `gql`, `query `, `mutation `, `operationName`, `documentId`.
   Persisted-query manifests are pure gold — they are the operation list.
2. **Error oracle / did-you-mean.** Most servers suggest corrections:
   `{ usr { id } }` → *"Cannot query field 'usr' on type 'Query'. Did you mean
   'user'?"* Walk the alphabet. See `technique_graphql_error_oracle`.
3. **Field suggestion on types.** `{ user { xx } }` leaks the field list of
   `User` the same way.
4. **`__typename` is almost never blocked** — it works where full introspection
   does not, and confirms a field's return type.
5. **Sibling environments.** Staging/dev of the same schema usually leaves
   introspection on. Also check `.map` sourcemaps and mobile apps — an APK ships
   the operation set (`technique_flutter_apk_mining`, `decompile_before_bruteforce`).

> **semtech:** AppSync schema proved fully enumerable although introspection was
> disabled — that finding is the method working.
> **MediaMarkt:** schema map already built at `graphql/schema_map.html`.

---

## PART 3 — THE TWO-ACCOUNT DIFF (the only methodology that produces evidence)

A GraphQL authz finding without two accounts is a Gate-2 fail — you showed the
primitive, not the asset.

1. Account **A** and account **B** in different tenants. Log both.
2. Run the operation legitimately as A. Capture the full request.
3. Replay it **byte-identical as B**, changing only the object id.
4. Capture A's data returned to B. *That* is the report.
5. **Negative control:** a random/nonexistent id must return not-found, not
   data. Without this, "coincidence" is still on the triager's menu.

**Escalation ladder** — climb it before writing up, each rung is worth more:
```
read one field  →  read whole object  →  read across tenant
     →  WRITE one field  →  DELETE  →  delete/modify at scale
```
`paid-reality` measures this ladder at **400× between the bottom and top rung of
the same class** ($50 → $20,000). If your verb is "view", keep climbing.

### The state nobody else tests
Everyone tests A-vs-B. Almost nobody tests **revoked state**: a *removed*
collaborator, expired trial, downgraded plan, cancelled invite, transferred
ownership, deleted-then-restored object. Sessions and tokens frequently outlive
the membership row.
> This is exactly what made the **Airtable** finding good — lead with the removed
> collaborator, never the plain cross-account read.

---

## PART 4 — WORKING AS INTENDED (do not submit these)

| Behaviour | Why it is not a bug |
|---|---|
| Introspection enabled | Informational at best. Never submit alone. |
| Field suggestions on | Same. It is a default. |
| Deep nesting accepted | Only a bug with a proven cost — and DoS is out of scope on most programs. **Do not probe this.** |
| Alias/batch amplification | Same. Volume ≠ impact (`hang_probes_are_not_low_volume`). |
| `__typename` returns | It is metadata, not data. |
| Any 200 on a control bypass | A bypass is not a vuln until it reaches data you should not have. |
| ID is an unguessable token | Not IDOR — need **enumerable** ids. GetYourGuide excludes this explicitly. |

**Control first or discard:** every batch opens with a positive control (a
request you know works) and a nonsense control (a request that must fail).
Uniform byte counts across "different" responses = a generic handler, not a bug.

---

## PART 5 — THE ESTATE (live, with the next concrete probe)

| Target | Endpoint | Next probe |
|---|---|---|
| **GetYourGuide** ★★★ | `integrator-portal-api.../graphql` (Apollo, 0 reports, added 2026-09-02) | Blocked on integrator signup. Then: authed network log → real op names → authz matrix on `linkIntegration`/`manage`. Tenant = INTEGRATION, multi-user membership → **cross-member and cross-integration diff**. ⛔ prefix `h1-rzyux`, list every record created. |
| **Adevinta** ★★★★ | `/anvil/api` | `Mutation.deleteAd` runs unauth. Close it on **your own throwaway ad**. Header `X-HackerOne-Research: rzyux`. |
| **MediaMarkt** ★★ | GraphQL, persisted-query allowlist bypassed | 57 identity-bearing ops → two-account diff on `GetPointsBalance`/`RedeemOption` (`$partyId`), `UpsertPushTokenV2` (`$communicationProfileId`). CF captcha ~6 req/5min — budget it. |
| **semtech** | AppSync | `inference` mutation takes an arbitrary publish channel. Cross-subscriber delivery = the impact. |
| **Klarna** | merchant API `updateOffer` | Price/stock write, batch, no merchantId. ⛔ never call without your own token. Blocked on merchant `tokenId`. ⛔ NO SCANNERS, `X-Bug-Bounty: h1-rzyux`. |
| **Airbnb** | 3 GraphQL leads | Blocked on variable shape — pull un-minified `.map` from sourcemaps, or capture the real flow. |
| **PDQ** | subscriptions | Class proven, came back duplicate. Do not re-test while the submission is open. |

---

## PART 6 — REPORT FRAMING

Title formula: **`Missing <operation>-level authorization on <Type>.<field> allows <role> to <verb> <asset> across <boundary>`**

- Lead with the *authorization decision that is absent*, not the id you changed.
- Name the boundary crossed (tenant / org / membership / plan).
- Show the asset obtained — victim's actual data, not a 200.
- Quote their own docs/UI stating the boundary exists. That pre-closes
  "working as intended" before triage reaches for it.
- State the two accounts and that both are yours. Pre-closes "self-inflicted".
- ⛔ Never write a "what I did not prove" paragraph (`feedback_report_no_self_concession`).
- Run every PoC command verbatim out of the draft before sending
  (`feedback_poc_must_run_verbatim`) — session headers do not carry into prose.
