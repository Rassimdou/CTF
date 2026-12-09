# Targeted XSS test catalog

Select rows only for observed authorized surfaces. Each is a hypothesis, not a finding.
Record actor control, delivery, parser sequence, viewer origin, policy, trigger,
positive/negative controls, code-caused oracle and cleanup. Mark unknown, untested
and not applicable separately. One blocked payload does not clear a renderer.

| ID | Boundary to investigate | Discriminating evidence / confound | Read |
| --- | --- | --- | --- |
| CTX-01 | HTML text becomes markup | Parsed elements versus literal text; execution needs a separate code oracle | [Module](parser-contexts.md) |
| CTX-02 | Quoted attribute boundary changes | Exact parsed attribute set and real event | [Module](parser-contexts.md) |
| CTX-03 | Unquoted attribute gains a second attribute | Whitespace/delimiters under the actual HTML parser | [Module](parser-contexts.md) |
| CTX-04 | URL consumer accepts executable scheme | Actual navigation/activation and browser policy | [Module](parser-contexts.md) |
| CTX-05 | JavaScript string embedding breaks its grammar | Valid surrounding syntax plus code marker | [Module](parser-contexts.md) |
| CTX-06 | Template literal interprets untrusted expression | Expression capability, not merely a delimiter in source | [Module](parser-contexts.md) |
| CTX-07 | HTML event attribute decodes before JS parsing | Capture attribute value then actual event | [Module](parser-contexts.md) |
| CTX-08 | CSS injection influences page without script | Classify style/resource effects separately | [Module](parser-contexts.md) |
| CTX-09 | Raw-text versus RCDATA handling differs | textarea/title are RCDATA; script/style use different parser states | [Module](parser-contexts.md) |
| DEL-01 | Reflected header cannot be set through claimed delivery | Establish attacker browser control of the request | [Module](delivery-and-persistence.md) |
| DEL-02 | Stored object reaches a different controlled viewer | Save/read-back and isolated B context | [Module](delivery-and-persistence.md) |
| DEL-03 | Preview and saved renderer differ | Compare identical object through observed paths | [Module](delivery-and-persistence.md) |
| DEL-04 | Paste-only editor behavior | Retain clipboard interaction; prove storage separately | [Module](delivery-and-persistence.md) |
| DEL-05 | Blind resource callback | Identify fetch versus JavaScript execution | [Module](delivery-and-persistence.md) |
| DEL-06 | Own-only settings execution | No assumed shared/admin view | [Module](delivery-and-persistence.md) |
| DOM-01 | URL fragment reaches HTML sink | Actual client path; lack of server reflection is irrelevant | [Module](dom-dataflow.md) |
| DOM-02 | API JSON later parsed as HTML | Trace final consumer, not response media type alone | [Module](dom-dataflow.md) |
| DOM-03 | Text node later reparsed | Safe first sink does not clear later sink | [Module](dom-dataflow.md) |
| DOM-04 | innerHTML script tag remains inert | Negative test does not clear active handler paths | [Module](dom-dataflow.md) |
| DOM-05 | Async route/update uses a different sink | Event and actual final DOM | [Module](dom-dataflow.md) |
| DOM-06 | Local state used as input | Prove how A sets B's relevant state | [Module](dom-dataflow.md) |
| SAN-01 | Sanitized output changed by a formatter | Inspect final output and execution | [Module](sanitization-and-mutation.md) |
| SAN-02 | Server parser and browser reparse disagree | Pin parser/version and compare trees | [Module](sanitization-and-mutation.md) |
| SAN-03 | Namespace/allowlist combination changes meaning | Configuration-specific browser outcome | [Module](sanitization-and-mutation.md) |
| SAN-04 | Attachment metadata expands into HTML | Actual editor expansion, not just encoded storage | [Module](sanitization-and-mutation.md) |
| SAN-05 | Trusted-content hook bypasses sanitizer | Reachable producer and consumer | [Module](sanitization-and-mutation.md) |
| SAN-06 | Named DOM property changes sanitizer state | Actual skip plus unsafe consumption | [Module](sanitization-and-mutation.md) |
| POL-01 | Report-only policy logs but does not block | Measure marker and disposition independently | [Module](csp-and-trusted-types.md) |
| POL-02 | Enforced policy blocks tested inline path | Mitigated vector, not globally benign | [Module](csp-and-trusted-types.md) |
| POL-03 | Multiple enforced policies overlap | All applicable restrictions must permit operation | [Module](csp-and-trusted-types.md) |
| POL-04 | Trusted Types string assignment rejects | Actual TypeError, unchanged DOM and supported runtime | [Module](csp-and-trusted-types.md) |
| POL-05 | Permissive trusted policy accepts unsafe content | Policy callback plus final execution | [Module](csp-and-trusted-types.md) |
| POL-06 | Nonce/allowed loader gadget | Independent acquisition/control path, no assumed bypass | [Module](csp-and-trusted-types.md) |
| MSG-01 | Untrusted sender reaches active consumer | Real cross-origin postMessage and sink | [Module](messages-and-clobbering.md) |
| MSG-02 | Allowed sender has lower-trust data | Input control within accepted peer | [Module](messages-and-clobbering.md) |
| MSG-03 | Safe text-only handler accepts arbitrary sender | No XSS; message integrity assessed separately | [Module](messages-and-clobbering.md) |
| MSG-04 | Structured message object evades string assumptions | Type/schema and actual clone behavior | [Module](messages-and-clobbering.md) |
| MSG-05 | Named element clobbers config without consumer | Primitive only until consequence established | [Module](messages-and-clobbering.md) |
| MSG-06 | Opaque sandbox cannot read parent | Execution realm versus prohibited bridge capability | [Module](messages-and-clobbering.md) |
| FRM-01 | Framework escape hatch consumes raw content | Actual untrusted path and sanitizer | [Module](frameworks-and-ssr.md) |
| FRM-02 | Template source compiled from data | Expression evaluation versus arbitrary execution | [Module](frameworks-and-ssr.md) |
| FRM-03 | SSR JSON terminates enclosing script | HTML parser boundary before JS/JSON parsing | [Module](frameworks-and-ssr.md) |
| FRM-04 | Hydration/later update changes rendering mode | Initial response and client state compared | [Module](frameworks-and-ssr.md) |
| FRM-05 | Diagram directives change sanitizing/rendering configuration | Type and trust checks across stages | [Module](frameworks-and-ssr.md) |
| UPL-01 | SVG image versus document navigation | Actual rendering mode and execution origin | [Module](uploads-and-renderers.md) |
| UPL-02 | Active upload on isolated origin | Intended active content versus cross-boundary effect | [Module](uploads-and-renderers.md) |
| UPL-03 | Metadata/filename enters preview HTML | Separate file-content and template paths | [Module](uploads-and-renderers.md) |
| UPL-04 | Download disposition versus later embedding | Do not generalize one navigation mode | [Module](uploads-and-renderers.md) |
| PRF-01 | Markup itself forges the supposed marker | Use an execution-only oracle | [Module](proof-and-classification.md) |
| PRF-02 | Helper/DevTools executes proof directly | Not application delivery | [Module](proof-and-classification.md) |
| PRF-03 | HttpOnly cookie present during same-origin execution | Cookie read limitation is not absence of script impact | [Module](proof-and-classification.md) |
| PRF-04 | Source-only complete data-flow defect | Label source evidence, no invented browser reproduction | [Module](proof-and-classification.md) |

These 52 hypotheses are not exhaustive. Extend from the application's actual
rendering contract, not from speculative endpoints or a universal payload spray.
