# PortSwigger: password reset poisoning

Source: [PortSwigger Web Security Academy](https://portswigger.net/web-security/host-header/exploiting/password-reset-poisoning)

The canonical attack pattern is:

1. A reset request causes the application to generate an absolute link.
2. The application trusts a Host or forwarded-host value supplied by the request.
3. The reset email contains an attacker-controlled origin but a valid victim token.
4. The victim follows the link and the token reaches the attacker-controlled origin.
5. The attacker uses the token at the legitimate application.

The primary control is to generate reset URLs from a trusted canonical configuration and to validate proxy/header trust. A victim click, mail scanner, or browser prefetch may affect exploitability but does not make request-derived URL construction safe.
