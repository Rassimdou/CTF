# Mobile and desktop authentication boundaries

Use owned devices/emulators, the authorized app build, controlled accounts, and recorded OS/browser versions. Mobile behavior changes with association settings, installation order, user choices, and platform version. A historical interception report does not prove current dispatch behavior.

## Callback ownership

Map external browser authorization -> redirect URI -> OS dispatch -> receiving app/component -> token exchange -> local and server session. Distinguish custom URL schemes, claimed HTTPS links, and loopback callbacks.

Inspect manifests/entitlements and domain association metadata where available. On Android, check the effective verified-link state rather than only the manifest flag; [Android's App Links documentation](https://developer.android.com/training/app-links/verify-applinks) explains the verification relationship. Do not reset unrelated user link preferences.

For a local callback test, route a synthetic marker or owned test authorization through the actual OS path and identify the receiver. A handler registration alone does not prove interception. Missing verified association may be mitigated by a protected code exchange; it is a precondition until authority is demonstrated.

## Code exchange and native-client state

Native apps can use public clients with PKCE. [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html) covers native-app OAuth redirect and browser practices. Determine whether the obtained artifact is a bearer magic link, authorization code, or transaction reference. They have different redemption requirements.

With a controlled flow, test code exchange with the correct verifier and with a fresh separate code plus a missing/wrong verifier. Reusing an already consumed code confounds the PKCE test. A localhost redirect with a variable port can be legitimate; do not apply browser-client exact-port assumptions blindly.

## Exported components and webviews

Review whether deep links or exported components accept identity tokens, login-complete flags, account IDs, or destinations from untrusted callers. Confirm the backend validates the resulting authority. An activity showing the logged-in screen can still have no server privileges.

For embedded webviews, trace navigation allowlists, JavaScript bridge exposure, message origin checks, and credential sharing only where they connect to account control. Use controlled local pages; a webview being present is not an authentication vulnerability.

## Desktop callback and IPC

Inspect local listeners, custom-protocol handlers, and process-to-process messages involved in login. Determine what binds an incoming callback to the requesting app session and whether another controlled local process can complete or replace it.

State the required local foothold. A local malicious-process scenario is not a remote zero-click ATO. Use synthetic tokens or owned login transactions and avoid inspecting other users' processes or credential stores.

## Credential storage and transport

Review tokens in app-controlled logs, crash reports, clipboard operations, URL histories, backups, or bundled configuration. Distinguish public client identifiers from secrets. A secret embedded in a client may be recoverable by its users, but its actual authority and service-side restrictions determine impact.

Use local test credentials and document whether a demonstrated transport interception required a trusted test CA, debug build, user-installed profile, or disabled TLS verification. Installing a test CA does not prove that the app accepts arbitrary untrusted certificates.

## Device/session revocation

After removing a device through the supported control, test new protected operations with its old credentials. Identify whether revocation is immediate, token-expiry-based, or limited to refresh. Check the mobile/desktop route separately from browser cookies, including pending device pairing and offline-to-online resumption.

## Result

Record dispatch evidence, artifact type, acquisition prerequisites, exchange bindings, and resulting principal. Fix callback ownership and transaction binding, reduce secret exposure, and enforce backend assurance. Preserve supported app/browser/OS combinations in regression tests.
