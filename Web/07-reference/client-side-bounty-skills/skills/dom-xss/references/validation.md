# DOM XSS validation

## Evidence chain

Record the shareable input or attacker-owned object; the exact transformation order; the sink call and its argument at runtime; the rendered DOM or navigation; and the execution proof in a fresh profile. Retain a clean control run without the candidate input.

## Decision points

- If the value becomes text via `textContent` or a framework's ordinary text binding, try a different path rather than assuming XSS.
- If HTML is inserted, determine whether the sanitizer removes active content and whether browser parsing changes the DOM after sanitization. Do not infer bypass from an odd-looking string alone.
- If the value becomes a URL, identify the element and navigation action. `href`, `src`, `formAction`, and `location` have different execution and policy rules.
- If a CSP error appears, capture the actual policy and test permitted application gadgets only when a realistic input reaches them. A proof that requires removing CSP is a different, weaker claim.
- If a payload requires the victim to type script in the console, edit local storage manually, or control a privileged same-origin frame, it is not an externally triggered DOM XSS proof.

Useful references: [PortSwigger DOM Invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader), [PortSwigger DOM XSS](https://portswigger.net/web-security/cross-site-scripting/dom-based), [OWASP DOM XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html).
