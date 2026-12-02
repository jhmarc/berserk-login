"""
BERSERK LOGIN SYSTEM  -  Flask + SQLite
Security features are marked with [SEC] so they are easy to find and explain.
"""
import hmac
import os
import re
import secrets
import sqlite3
import time
from datetime import timedelta
from functools import wraps

from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from joserfc import jwt
from joserfc.errors import JoseError
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DB_PATH = os.path.join(INSTANCE_DIR, "users.db")
os.makedirs(INSTANCE_DIR, exist_ok=True)
load_dotenv(os.path.join(BASE_DIR, ".env"))

# ----------------------------------------------------------------- settings
MAX_FAILED_ATTEMPTS = 5          # per account before lockout
LOCKOUT_SECONDS = 15 * 60        # 15 minutes
IP_MAX_FAILURES = 10             # per IP inside the window
IP_WINDOW_SECONDS = 15 * 60
SESSION_IDLE_MINUTES = 30

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,}$")
COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456789", "1234567890",
    "qwertyuiop", "iloveyou123", "admin12345", "letmein123", "welcome123",
}


# ------------------------------------------------------------ secret key
def load_secret_key() -> bytes:
    """[SEC] Secret key is never hard-coded. Env var first, otherwise a random
    key is generated once and stored in a file only the owner can read."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key.encode()
    path = os.path.join(INSTANCE_DIR, "secret.key")
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
    with open(path, "rb") as f:
        return f.read()


app = Flask(__name__)
cookie_secure = os.environ.get("COOKIE_SECURE") == "1"
app.config.update(
    SECRET_KEY=load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,      # [SEC] JS cannot read the cookie (XSS)
    SESSION_COOKIE_SAMESITE="None" if cookie_secure else "Lax",
    # [SEC] Set COOKIE_SECURE=1 when served over HTTPS (production)
    SESSION_COOKIE_SECURE=cookie_secure,
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=SESSION_IDLE_MINUTES),
    MAX_CONTENT_LENGTH=16 * 1024,      # [SEC] reject huge request bodies
)

def create_apple_client_secret():
    client_id = os.environ.get("APPLE_CLIENT_ID")
    team_id = os.environ.get("APPLE_TEAM_ID")
    key_id = os.environ.get("APPLE_KEY_ID")
    key_path = os.environ.get("APPLE_PRIVATE_KEY_PATH")
    if not all((client_id, team_id, key_id, key_path)):
        return ""
    if not os.path.isabs(key_path):
        key_path = os.path.join(BASE_DIR, key_path)

    with open(key_path, "rb") as key_file:
        private_key = key_file.read()
    now = int(time.time())
    encoded = jwt.encode(
        {"alg": "ES256", "kid": key_id},
        {
            "iss": team_id,
            "iat": now,
            "exp": now + 60 * 60 * 24 * 180,
            "aud": "https://appleid.apple.com",
            "sub": client_id,
        },
        private_key,
    )
    return encoded.decode("ascii")


oauth = OAuth(app)
oauth.register(
    name="google",
    client_id=os.environ.get("GOOGLE_CLIENT_ID", ""),
    client_secret=os.environ.get("GOOGLE_CLIENT_SECRET", ""),
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)
oauth.register(
    name="apple",
    client_id=os.environ.get("APPLE_CLIENT_ID", ""),
    client_secret=create_apple_client_secret(),
    server_metadata_url="https://appleid.apple.com/.well-known/openid-configuration",
    token_endpoint_auth_method="client_secret_post",
    client_kwargs={"scope": "openid email"},
)


# --------------------------------------------------------------- database
def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
            email           TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash   TEXT NOT NULL,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until    INTEGER NOT NULL DEFAULT 0,
            created_at      INTEGER NOT NULL,
            last_login      INTEGER
        );
        CREATE TABLE IF NOT EXISTS login_attempts (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            ip       TEXT NOT NULL,
            username TEXT,
            ts       INTEGER NOT NULL,
            success  INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_attempts_ip_ts ON login_attempts(ip, ts);
        CREATE TABLE IF NOT EXISTS audit_log (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            ts       INTEGER NOT NULL,
            event    TEXT NOT NULL,
            username TEXT,
            ip       TEXT
        );
        CREATE TABLE IF NOT EXISTS oauth_accounts (
            provider   TEXT NOT NULL,
            subject    TEXT NOT NULL,
            user_id    INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            PRIMARY KEY (provider, subject),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        """
    )
    db.commit()
    db.close()
    try:
        os.chmod(DB_PATH, 0o600)       # [SEC] DB file readable by owner only
    except OSError:
        pass


# DUMMY hash so a login for a non-existent user takes the same time as a real
# one. [SEC] prevents user enumeration through response timing.
DUMMY_HASH = generate_password_hash("dummy-password-for-timing")


def client_ip() -> str:
    return request.remote_addr or "unknown"


def audit(event: str, username: str | None = None):
    """[SEC] Accountability: every important action is logged (no passwords)."""
    get_db().execute(
        "INSERT INTO audit_log (ts, event, username, ip) VALUES (?,?,?,?)",
        (int(time.time()), event, username, client_ip()),
    )
    get_db().commit()


# ------------------------------------------------------------- validation
def validate_password(pw: str, username: str) -> str | None:
    """[SEC] Password policy. Returns an error message or None if valid."""
    if len(pw) < 10:
        return "Password must be at least 10 characters."
    if len(pw) > 128:
        return "Password must be 128 characters or fewer."
    classes = sum([
        bool(re.search(r"[a-z]", pw)),
        bool(re.search(r"[A-Z]", pw)),
        bool(re.search(r"\d", pw)),
        bool(re.search(r"[^A-Za-z0-9]", pw)),
    ])
    if classes < 3:
        return "Use at least 3 of: lowercase, uppercase, numbers, symbols."
    if pw.lower() in COMMON_PASSWORDS:
        return "That password is too common. Choose another one."
    if username.lower() in pw.lower():
        return "Password must not contain your username."
    return None


# ------------------------------------------------------------------- CSRF
def csrf_token() -> str:
    """[SEC] One random token per session, embedded in every form."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_from_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf", "")
        # constant-time comparison
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, "Invalid or missing security token. Refresh and try again.")


# -------------------------------------------------------- security headers
@app.after_request
def set_security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self'; frame-ancestors 'none'; form-action 'self'; "
        "base-uri 'none'; object-src 'none'"
    )  # [SEC] blocks injected scripts, clickjacking, rogue form targets
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if app.config["SESSION_COOKIE_SECURE"]:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if not request.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store"   # no cached private pages
    return resp


# ---------------------------------------------------------- auth helpers
def current_user():
    uid = session.get("uid")
    if uid is None:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            session.clear()
            flash("Sign in to continue.", "info")
            return redirect(url_for("login"))
        g.user = user
        return view(*args, **kwargs)
    return wrapped


def ip_is_blocked(ip: str) -> bool:
    """[SEC] Rate limiting per IP (slows down brute force / credential stuffing)."""
    since = int(time.time()) - IP_WINDOW_SECONDS
    row = get_db().execute(
        "SELECT COUNT(*) AS c FROM login_attempts WHERE ip=? AND ts>? AND success=0",
        (ip, since),
    ).fetchone()
    return row["c"] >= IP_MAX_FAILURES


def record_attempt(username: str, success: bool):
    get_db().execute(
        "INSERT INTO login_attempts (ip, username, ts, success) VALUES (?,?,?,?)",
        (client_ip(), username[:64], int(time.time()), int(success)),
    )
    get_db().commit()


def oauth_provider_configured(provider: str) -> bool:
    if provider == "google":
        return bool(os.environ.get("GOOGLE_CLIENT_ID") and
                    os.environ.get("GOOGLE_CLIENT_SECRET"))
    return bool(
        os.environ.get("APPLE_CLIENT_ID")
        and os.environ.get("APPLE_TEAM_ID")
        and os.environ.get("APPLE_KEY_ID")
        and os.environ.get("APPLE_PRIVATE_KEY_PATH")
    )


def oauth_callback_url(provider: str) -> str:
    endpoint = url_for(f"{provider}_callback")
    public_base_url = os.environ.get(
        "PUBLIC_BASE_URL", "http://127.0.0.1:5000"
    ).rstrip("/")
    return f"{public_base_url}{endpoint}"


def create_oauth_username(email: str) -> str:
    base = re.sub(r"[^A-Za-z0-9_]", "_", email.split("@", 1)[0]).strip("_")
    base = (base or "Player")[:14]
    db = get_db()
    while True:
        username = f"{base}_{secrets.token_hex(2)}"
        if db.execute(
            "SELECT 1 FROM users WHERE username = ? COLLATE NOCASE",
            (username,),
        ).fetchone() is None:
            return username


def sign_in_with_oauth(provider: str, subject: str, email: str):
    db = get_db()
    now = int(time.time())
    db.execute("BEGIN IMMEDIATE")
    linked = db.execute(
        "SELECT user_id FROM oauth_accounts WHERE provider=? AND subject=?",
        (provider, subject),
    ).fetchone()

    if linked is not None:
        user_id = linked["user_id"]
    else:
        user = db.execute(
            "SELECT id, username FROM users WHERE email = ? COLLATE NOCASE",
            (email,),
        ).fetchone()
        if user is None:
            username = create_oauth_username(email)
            password_hash = generate_password_hash(
                secrets.token_urlsafe(48), method="scrypt"
            )
            cursor = db.execute(
                "INSERT INTO users (username, email, password_hash, created_at) "
                "VALUES (?,?,?,?)",
                (username, email.lower(), password_hash, now),
            )
            user_id = cursor.lastrowid
            audit_event = "oauth_register"
            audit_username = username
        else:
            user_id = user["id"]
            audit_event = "oauth_link"
            audit_username = user["username"]
        db.execute(
            "INSERT INTO oauth_accounts (provider, subject, user_id, created_at) "
            "VALUES (?,?,?,?)",
            (provider, subject, user_id, now),
        )

    db.execute("UPDATE users SET last_login=? WHERE id=?", (now, user_id))
    db.commit()
    if linked is not None:
        user = db.execute(
            "SELECT username FROM users WHERE id=?", (user_id,)
        ).fetchone()
        audit_event = f"oauth_login_{provider}"
        audit_username = user["username"]
    audit(audit_event, audit_username)

    session.clear()
    session["uid"] = user_id
    session["csrf"] = secrets.token_urlsafe(32)
    session.permanent = True
    return redirect(url_for("dashboard"))


def begin_oauth(provider: str):
    if session.get("uid"):
        return redirect(url_for("dashboard"))
    if not oauth_provider_configured(provider):
        setup = {
            "google": "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET",
            "apple": (
                "APPLE_CLIENT_ID, APPLE_TEAM_ID, APPLE_KEY_ID, and "
                "APPLE_PRIVATE_KEY_PATH"
            ),
        }[provider]
        flash(
            f"{provider.title()} sign-in is not configured. Set {setup} and restart the app.",
            "error",
        )
        return redirect(url_for("login"))

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    session[f"oauth_nonce_{provider}_{state}"] = nonce
    client = oauth.create_client(provider)
    extra = {"response_mode": "query"} if provider == "apple" else {}
    return client.authorize_redirect(
        oauth_callback_url(provider), state=state, nonce=nonce, **extra
    )


def finish_oauth(provider: str):
    state = request.args.get("state", "")
    nonce = session.pop(f"oauth_nonce_{provider}_{state}", None)
    if not nonce:
        abort(400, "Invalid or expired sign-in request. Please try again.")

    try:
        client = oauth.create_client(provider)
        token = client.authorize_access_token()
        claims = token.get("userinfo")
        if claims is None:
            claims = client.parse_id_token(token, nonce=nonce)
    except OAuthError as exc:
        app.logger.warning("%s sign-in failed: %s", provider, exc.error)
        flash(f"{provider.title()} sign-in could not be completed. Please try again.", "error")
        return redirect(url_for("login"))
    except JoseError:
        app.logger.warning("%s sign-in returned an invalid identity token", provider)
        flash(f"{provider.title()} sign-in could not be verified. Please try again.", "error")
        return redirect(url_for("login"))

    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        flash("The provider did not return a valid account identifier.", "error")
        return redirect(url_for("login"))

    email = claims.get("email")
    email_verified = claims.get("email_verified")
    verified = email_verified is True or str(email_verified).lower() == "true"
    if not verified or not isinstance(email, str) or not EMAIL_RE.match(email):
        linked_user = get_db().execute(
            "SELECT users.email FROM oauth_accounts "
            "JOIN users ON users.id = oauth_accounts.user_id "
            "WHERE oauth_accounts.provider=? AND oauth_accounts.subject=?",
            (provider, subject),
        ).fetchone()
        if linked_user is None:
            flash("The provider did not return a verified email address.", "error")
            return redirect(url_for("login"))
        email = linked_user["email"]

    return sign_in_with_oauth(provider, subject, email)


# ----------------------------------------------------------------- routes
@app.get("/")
def index():
    return redirect(url_for("dashboard" if session.get("uid") else "login"))


@app.get("/login")
def login():
    if session.get("uid"):
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.get("/auth/google")
def google_login():
    return begin_oauth("google")


@app.get("/auth/google/callback")
def google_callback():
    return finish_oauth("google")


@app.get("/auth/apple")
def apple_login():
    return begin_oauth("apple")


@app.get("/auth/apple/callback")
def apple_callback():
    return finish_oauth("apple")


GENERIC_FAIL = "Wrong username or password, or the account is temporarily locked."


@app.post("/login")
def login_post():
    ip = client_ip()
    if ip_is_blocked(ip):
        audit("login_blocked_ip")
        flash("Too many failed attempts. Try again in 15 minutes.", "error")
        return render_template("login.html"), 429

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    # [SEC] Input validation before touching the database
    if not USERNAME_RE.match(username) or not (1 <= len(password) <= 128):
        check_password_hash(DUMMY_HASH, password[:128])
        record_attempt(username, False)
        flash(GENERIC_FAIL, "error")
        return render_template("login.html", username=""), 401

    db = get_db()
    # [SEC] Parameterised query -> SQL injection is not possible
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    now = int(time.time())

    if user is None:
        check_password_hash(DUMMY_HASH, password)   # equalise timing
        record_attempt(username, False)
        audit("login_fail_unknown_user", username)
        flash(GENERIC_FAIL, "error")
        return render_template("login.html", username=username), 401

    if user["locked_until"] > now:
        check_password_hash(DUMMY_HASH, password)
        record_attempt(username, False)
        audit("login_while_locked", username)
        flash(GENERIC_FAIL, "error")
        return render_template("login.html", username=username), 401

    if not check_password_hash(user["password_hash"], password):
        fails = user["failed_attempts"] + 1
        locked_until = now + LOCKOUT_SECONDS if fails >= MAX_FAILED_ATTEMPTS else 0
        if locked_until:
            fails = 0
            audit("account_locked", username)
        db.execute(
            "UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
            (fails, locked_until, user["id"]),
        )
        db.commit()
        record_attempt(username, False)
        audit("login_fail", username)
        flash(GENERIC_FAIL, "error")
        return render_template("login.html", username=username), 401

    # ---- success
    db.execute(
        "UPDATE users SET failed_attempts=0, locked_until=0, last_login=? WHERE id=?",
        (now, user["id"]),
    )
    db.commit()
    record_attempt(username, True)
    audit("login_success", user["username"])

    # [SEC] Session fixation defence: wipe the old session, issue a new one
    session.clear()
    session["uid"] = user["id"]
    session["csrf"] = secrets.token_urlsafe(32)
    session.permanent = True
    return redirect(url_for("dashboard"))


@app.get("/register")
def register():
    if session.get("uid"):
        return redirect(url_for("dashboard"))
    return render_template("register.html")


@app.post("/register")
def register_post():
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip()
    password = request.form.get("password", "")
    confirm = request.form.get("confirm", "")

    error = None
    if not USERNAME_RE.match(username):
        error = "Username must be 3-20 characters: letters, numbers, underscore."
    elif len(email) > 254 or not EMAIL_RE.match(email):
        error = "Enter a valid email address."
    elif password != confirm:
        error = "Passwords do not match."
    else:
        error = validate_password(password, username)

    if error:
        flash(error, "error")
        return render_template("register.html", username=username, email=email), 400

    db = get_db()
    try:
        db.execute(
            "INSERT INTO users (username, email, password_hash, created_at) VALUES (?,?,?,?)",
            # [SEC] Confidentiality: password is stored only as a salted scrypt hash
            (username, email.lower(), generate_password_hash(password, method="scrypt"),
             int(time.time())),
        )
        db.commit()
    except sqlite3.IntegrityError:
        # [SEC] Don't reveal which field was taken
        flash("That username or email is not available.", "error")
        return render_template("register.html", username=username, email=email), 409

    audit("register", username)
    flash("Account created. Sign in to continue.", "success")
    return redirect(url_for("login"))


@app.get("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=g.user)


@app.post("/logout")        # [SEC] POST + CSRF token so other sites can't log you out
@login_required
def logout():
    audit("logout", g.user["username"])
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("login"))


@app.get("/help")
def help_page():
    return render_template("help.html")


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
def client_error(err):
    # [SEC] Friendly, non-technical errors. No stack traces leaked.
    return render_template("error.html", code=err.code, message=err.description), err.code


@app.errorhandler(500)
def server_error(_err):
    return render_template("error.html", code=500, message="Something went wrong on our side."), 500


# Format timestamps in templates
@app.template_filter("dt")
def fmt_dt(ts):
    return time.strftime("%b %d, %Y %H:%M", time.localtime(ts)) if ts else "First sign-in"


init_db()

if __name__ == "__main__":
    # debug=False: [SEC] the Werkzeug debugger allows remote code execution
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "5000")),
        debug=False,
    )
