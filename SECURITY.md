# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use **Security → Report a vulnerability** on the GitHub repository (private vulnerability reporting).

Include the Umon version (`umon/__init__.py`), the operating system, how it was installed (system or user) and steps to reproduce. Remove tokens, passwords and addresses from logs first.

## Supported versions

Only the latest release receives security fixes.

## Hardening checklist

- Publish only the status page port (8788); keep the panel port (8787) closed to the internet or behind a TLS proxy.
- Turn on 2FA (`umon web 2fa on`).
- Keep the web panel off when it is not needed (`umon web off`).
