# Berserk Login System (Flask + SQLite)

## Run
```
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000 → click **Create an account**, then sign in.
The database (`instance/users.db`) and secret key are created automatically.

## GitHub Pages
GitHub Pages cannot run the Flask backend. The root `index.html` redirects visitors
to the live Flask app at `https://berserk-login.onrender.com/login`; the Pages
address itself does not host login, registration, SQLite, or OAuth.

For HTTPS/production: set `COOKIE_SECURE=1` and optionally `SECRET_KEY=<random>`; run behind gunicorn + HTTPS reverse proxy.

## Deploy for public login
GitHub Pages is not capable of running this Flask app. The recommended public
deployment is Render:

1. Open the Render dashboard and connect this GitHub repository as a Blueprint.
2. Render reads `render.yaml`, installs the dependencies, and starts the app
   with Gunicorn. The deployed app is at `https://berserk-login.onrender.com`.
3. If enabling OAuth, set `PUBLIC_BASE_URL` to that HTTPS URL and configure the
   provider credentials, then redeploy.

`render.yaml` selects Render's free web-service plan, generates a persistent
`SECRET_KEY`, and enables secure cookies. This free plan is suitable for a
public demo, not for accounts that need durable storage: Render's free service
filesystem is temporary, so SQLite users and data are lost when the service
spins down, restarts, or redeploys. Free services also sleep after 15 minutes
without traffic and can take about a minute to wake up. Durable account storage
requires a separate persistent database or paid storage.

## Google and Apple sign-in
Copy `.env.example` to `.env` and fill in the values from your provider accounts.
The app loads `.env` locally; do not commit `.env` or provider keys.

Register these exact callback URLs with each provider:
- Google: `http://127.0.0.1:5000/auth/google/callback`
- Apple: `https://your-domain/auth/apple/callback` (Apple requires a public
  HTTPS domain; use your deployed app's domain).

For Google, create an OAuth client with application type **Web application** and
add the callback URL to its authorized redirect URIs. Set
`GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in `.env`.

For Apple, enable **Sign in with Apple** for an App ID, create a Services ID, and
configure its domain and return URL to match the public app. Set `APPLE_CLIENT_ID`
to the Services ID, plus `APPLE_TEAM_ID` and `APPLE_KEY_ID`; save the downloaded
`.p8` private key at the ignored path `instance/AuthKey.p8`. Never commit this key.

For production, set `PUBLIC_BASE_URL` to the HTTPS origin of the Flask app and
`COOKIE_SECURE=1`. Add the same provider settings as environment secrets on the
Python host. GitHub Pages cannot run the Flask OAuth callbacks, so the complete
login flow requires a Python-capable host.

## Structure
- `app.py` – backend (routes, auth, security, SQLite)
- `templates/` – HTML (Jinja2)
- `static/css/style.css` – site styles
- `static/img/berserk.jpg` – your background image
- `index.html` – redirects GitHub Pages visitors to the live Flask app
- `.venv/`, `instance/`, `__pycache__/` – local/generated files ignored by Git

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
