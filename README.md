# Berserk Login System (Flask + SQLite)

## Run
```
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000 → click **Create an account**, then sign in.
The database (`instance/users.db`) and secret key are created automatically.

For HTTPS/production: set `COOKIE_SECURE=1` and optionally `SECRET_KEY=<random>`; run behind gunicorn + HTTPS reverse proxy.

## Google and Apple sign-in
Register these callback URLs with each provider:
- Google: `http://127.0.0.1:5000/auth/google/callback`
- Apple: `https://your-domain/auth/apple/callback` (Apple requires a secure public domain)

Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` for Google. For Apple, set
`APPLE_CLIENT_ID` (your Services ID), `APPLE_TEAM_ID`, `APPLE_KEY_ID`, and
`APPLE_PRIVATE_KEY_PATH` (path to the downloaded `.p8` key). Set
`PUBLIC_BASE_URL` to the public site origin when running behind a reverse proxy,
and set `COOKIE_SECURE=1` when that site uses HTTPS. Keep provider credentials
and signing keys out of source control.

## Structure
- `app.py` – backend (routes, auth, security, SQLite)
- `templates/` – HTML (Jinja2)
- `static/css/style.css` – Valorant-style design
- `static/img/berserk.jpg` – your background image

## Security checklist (search `[SEC]` in app.py)
| Concept | Implementation |
|---|---|
| Authentication | Username + password, generic error messages, lockout after 5 fails (15 min), per-IP rate limit |
| Confidentiality | Passwords stored as salted **scrypt** hashes (never plain text); HttpOnly session cookie; Secure cookie + HSTS on HTTPS; DB/key file permissions 600 |
| Integrity | **CSRF tokens** on every POST; parameterised SQL (no SQL injection); server-side input validation; Jinja auto-escaping (XSS) |
| Availability | Rate limiting, request size limit |
| Session management | New session on login (anti-fixation), 30-min idle timeout, POST-only logout |
| Accountability | `audit_log` table (logins, failures, lockouts, logout) |
| Secure headers | CSP, X-Frame-Options, nosniff, Referrer-Policy, no-store cache |
| Other | Timing-safe login (dummy hash), no user enumeration, debug off, no stack traces shown |
