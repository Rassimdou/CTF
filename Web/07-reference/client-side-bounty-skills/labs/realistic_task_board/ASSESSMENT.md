# Daymark skill exercise: browser results

Daymark was built as an ordinary front-end task board. The builder was not given a security-testing brief and was not asked to add a vulnerability. Tests ran on Chromium 151.0.7922.173 with fresh temporary browser contexts against loopback servers.

## Share link and DOM XSS

The tested path was `task form → localStorage → Share button → base64url snapshot in #task= → clean browser preview → Add to my board → localStorage and rendered card`.

The attacker-side task title contained an inert `<img src=x onerror=...>` marker. The ordinary UI created and shared it. In a clean context the preview showed the shared task description, but the marker did not execute either on preview or import. After import, the stored title and visible card title still matched the literal payload, and the card contained zero image elements. The probe is [attack_probe.py](attack_probe.py).

The runtime result was `NO_EXECUTION`. Source review matched the observation: title and description render through `textContent`; the share decoder validates the version, ID, status, date, and field lengths, then returns only a normalized field set. No script-capable sink was reached, so a CSP bypass branch was not applicable. The Python static server also sent no CSP header; that alone did not create an XSS finding.

## Framed editor and clickjacking

The local editor loaded in a cross-origin iframe. The test aligned a transparent frame's Delete button over an attacker-page button labeled “Save changes” and clicked the decoy position. The target raised its native confirmation: `Delete “Outline the autumn launch”? This can't be undone.` Dismissing the prompt left all seven tasks intact. The [frame probe](frame_probe.py) checks this sequence.

This establishes frameability and a possible UI-redressing lead. It did not establish a silent one-click deletion: the browser confirmation interrupted the deceptive action. The actual result depends on deployed framing headers and whether a victim would accept the explicit delete prompt. Treat frameability as a hardening concern here, not a confirmed bounty finding.

## Skill evaluation

- `client-side-hunt` found a realistic attacker-controlled share path and separated it from same-browser localStorage.
- `dom-xss` required a fresh victim context and an execution marker; markup-looking text was not counted as execution.
- `cross-origin-browser-actions` distinguished a frameable page from a demonstrated deceptive action.
- `validate-client-finding` stopped both candidates before a reportable impact claim.

These are local training results for one app and one Chromium build. They do not generalize to another deployment or browser.
