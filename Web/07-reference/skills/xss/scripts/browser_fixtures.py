#!/usr/bin/env python3
"""Run embedded synthetic XSS distinctions with intercepted, non-network pages.

Requires an existing Playwright installation and Chromium. No target URL, real
profile, external script, listener or credential is accepted. Nothing is installed.
All browser requests are fulfilled locally or aborted; service workers are blocked.
"""
import argparse
import html
import json
from urllib.parse import urlsplit

MARKER = "fixture-executed"
CODE = "window.__xss_marker='fixture-executed'"
EVENT = '<img src="/missing" onerror="' + CODE + '">'
SCRIPT = "<script>" + CODE + "</script>"


def documents():
    """Each case has an embedded document and application bootstrap."""
    cases = []

    def add(name, content="", boot="", headers=None, expected=False, **checks):
        cases.append(dict(name=name, content=content, boot=boot,
                          headers=headers or {}, expected=expected, **checks))

    add("html_text_encoded", "<main>" + html.escape(EVENT) + "</main>",
        nodes=0)
    add("text_content", '<main id="out"></main>',
        "document.querySelector('#out').textContent=" + json.dumps(EVENT),
        nodes=0)
    add("innerhtml_script_inert", '<main id="out"></main>',
        "document.querySelector('#out').innerHTML=" + json.dumps(SCRIPT))
    add("innerhtml_event_executes", '<main id="out"></main>',
        "document.querySelector('#out').innerHTML=" + json.dumps(EVENT),
        expected=True, nodes=1)
    add("csp_enforced_inline_blocked", EVENT,
        headers={"Content-Security-Policy": "script-src 'self'"},
        nodes=1, violation="enforce")
    add("csp_report_only_executes", EVENT,
        headers={"Content-Security-Policy-Report-Only": "script-src 'self'"},
        expected=True, nodes=1, violation="report")
    add("csp_multiple_policies_restrict", EVENT,
        headers={"Content-Security-Policy": "script-src 'self', script-src 'self' 'unsafe-inline'"},
        nodes=1, violation="enforce")
    add("trusted_types_blocks_string", '<main id="out"></main>',
        "try { document.querySelector('#out').innerHTML=" + json.dumps(EVENT) +
        "; } catch(e) { window.__tt_error=e.name; }",
        headers={"Content-Security-Policy": "require-trusted-types-for 'script'; trusted-types none"},
        nodes=0, tt_error="TypeError")
    add("trusted_types_permissive_policy", '<main id="out"></main>',
        "const p=trustedTypes.createPolicy('fixture',{createHTML:s=>s});"
        "document.querySelector('#out').innerHTML=p.createHTML(" + json.dumps(EVENT) + ");",
        headers={"Content-Security-Policy": "require-trusted-types-for 'script'; trusted-types fixture"},
        expected=True, nodes=1)
    # Avoid JSON-escaped double quotes changing the post-breakout HTML grammar.
    # The original double-quoted attribute fixture produced a syntax error;
    # that was a malformed test, not evidence the embedding was safe.
    ssr_event = ("<img src=/missing onerror=window.__xss_marker=String.fromCharCode("
                 + ",".join(str(ord(char)) for char in MARKER) + ")>")
    data = json.dumps({"q": "</script>" + ssr_event})
    add("ssr_json_unsafe_embedding", '<script type="application/json">' + data + "</script>",
        expected=True, nodes=1)
    safe_data = data.replace("<", "\\u003c")
    add("ssr_json_safe_embedding", '<script id="data" type="application/json">' + safe_data + "</script>",
        "window.__roundtrip=JSON.parse(document.querySelector('#data').textContent).q;",
        nodes=0, roundtrip="</script>" + ssr_event)
    for sink, expected in (("innerHTML", True), ("textContent", False)):
        add("postmessage_" + sink, '<main id="out"></main>',
            "addEventListener('message',e=>{if(e.data.kind==='fixture'){"
            "window.__message_origin=e.origin;"
            "document.querySelector('#out')." + sink + "=e.data.value;"
            "window.__message_seen=true;}});"
            "const f=document.createElement('iframe');f.src='https://sender.test/send';document.body.append(f);",
            expected=expected, message=True)
    add("svg_as_image", '<img src="/image.svg">', nodes=1)
    add("svg_document", expected=True, svg=True)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", default="/usr/bin/chromium",
                        help="Existing local Chromium executable; no download")
    args = parser.parse_args()
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        parser.exit(2, "Playwright unavailable; install only with separate approval or review fixtures as source.\n")

    results = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=args.browser, headless=True,
                                    chromium_sandbox=True)
        version = browser.version
        for case in documents():
            blocked = []
            context = browser.new_context(service_workers="block")
            # Observe policy events only; never sets the proof marker.
            context.add_init_script(
                "window.__violations=[];addEventListener('securitypolicyviolation',"
                "e=>window.__violations.push({disposition:e.disposition,directive:e.effectiveDirective}));")

            def route(request_route):
                request = request_route.request
                url = urlsplit(request.url)
                if request.method != "GET" or url.hostname not in ("fixture.test", "sender.test"):
                    blocked.append(request.url)
                    request_route.abort()
                    return
                if url.hostname == "sender.test" and url.path == "/send":
                    source = "<script>parent.postMessage({kind:'fixture',value:" + json.dumps(EVENT) + "},'https://fixture.test')</script>"
                    request_route.fulfill(status=200, content_type="text/html", body=source)
                elif url.hostname == "fixture.test" and url.path == "/image.svg":
                    source = '<svg xmlns="http://www.w3.org/2000/svg"><script>' + CODE + "</script></svg>"
                    request_route.fulfill(status=200, content_type="image/svg+xml", body=source)
                elif url.hostname == "fixture.test" and url.path == "/boot.js":
                    request_route.fulfill(status=200, content_type="text/javascript",
                                          body=case["boot"] + ";window.__fixture_ready=true;")
                elif url.hostname == "fixture.test" and url.path == "/case":
                    source = '<!doctype html><meta charset="utf-8"><body>' + case["content"] + '<script src="/boot.js"></script>'
                    request_route.fulfill(status=200, content_type="text/html",
                                          headers=case["headers"], body=source)
                else:
                    request_route.fulfill(status=404, content_type="text/plain", body="fixture missing")

            context.route("**/*", route)
            page = context.new_page()
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            try:
                page.goto("https://fixture.test/image.svg" if case.get("svg") else "https://fixture.test/case",
                          wait_until="load")
                if not case.get("svg"):
                    page.wait_for_function("window.__fixture_ready===true", timeout=3000)
                if case.get("message"):
                    page.wait_for_function("window.__message_seen===true", timeout=3000)
                    page.wait_for_function(
                        "Array.from(document.images).every(i=>i.complete)", timeout=3000)
                if case["expected"]:
                    page.wait_for_function("window.__xss_marker==='fixture-executed'", timeout=3000)
                if case.get("violation"):
                    page.wait_for_function("window.__violations.some(v=>v.disposition===" +
                                           json.dumps(case["violation"]) + ")", timeout=3000)
                observed = page.evaluate("""() => ({
                    marker: window.__xss_marker || null, origin: location.origin,
                    images: document.querySelectorAll('img').length,
                    violations: window.__violations || [], tt_error: window.__tt_error || null,
                    roundtrip: window.__roundtrip || null,
                    sender: window.__message_origin || null
                })""")
                assert (observed["marker"] == MARKER) == case["expected"], observed
                assert observed["origin"] == "https://fixture.test", observed
                if "nodes" in case:
                    assert observed["images"] == case["nodes"], observed
                if "tt_error" in case:
                    assert observed["tt_error"] == case["tt_error"], observed
                if "roundtrip" in case:
                    assert observed["roundtrip"] == case["roundtrip"], observed
                if case.get("message"):
                    assert observed["sender"] == "https://sender.test", observed
                assert not errors, errors
                assert not blocked, blocked
                results.append({"id":case["name"], "passed":True, "observed":observed})
            except Exception as error:
                results.append({"id":case["name"], "passed":False, "error":str(error),
                                "page_errors":errors, "blocked_requests":blocked})
            finally:
                context.close()
        browser.close()
    print(json.dumps({"browser":version, "cases":results,
                      "passed":sum(r["passed"] for r in results), "total":len(results),
                      "scope":"Embedded synthetic fixtures only; all page requests intercepted."}, indent=2))
    return 0 if all(r["passed"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
