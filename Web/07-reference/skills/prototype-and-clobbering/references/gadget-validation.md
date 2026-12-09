# Gadget validation

## Pollution

Record the exact input syntax accepted by the parser, the changed prototype property, the line or stack that reads it, and the downstream sink. Distinguish own properties from inherited properties. Test after a full reload, since stale console changes can falsely implicate the URL.

## Clobbering

Record injected markup, the name/id lookup, the resulting runtime type and value, the sink, and whether the same markup survives the application's sanitizer. A DOM property appearing in the console is not enough; application code must use it in a security-relevant way.

## Report threshold

The complete source → gadget → sink path runs in the victim's ordinary browser state and has a realistic attacker delivery route. If no gadget is found, retain it as a research note rather than a vulnerability report.
