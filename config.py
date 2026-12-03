import os

# Folder where this file lives (the project root)
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

DATABASE_PATH = os.path.join(BASE_DIR, "database", "sentra.db")
SCHEMA_PATH = os.path.join(BASE_DIR, "database", "schema.sql")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")

# Flask uses this key to sign the session cookie so it cannot be tampered with.
# For development only. For the final deployment we set a real value in the environment.
SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-change-this-key")

SESSION_COOKIE_HTTPONLY = True    # JavaScript cannot read the cookie
SESSION_COOKIE_SAMESITE = "Lax"   # the browser will not send it on most cross-site requests

# ---------- Upload rules ----------
ALLOWED_EXTENSIONS = (".log", ".txt")
MAX_UPLOAD_BYTES = 2 * 1024 * 1024            # 2 MB per file
MAX_UPLOAD_LINES = 20000                      # lines per file
MAX_CONTENT_LENGTH = MAX_UPLOAD_BYTES + 64 * 1024   # Flask rejects bigger requests (form overhead included)

# ---------- Detection rule ----------
# Alert when one IP has at least FAILED_LOGIN_THRESHOLD failed logins
# within WINDOW_MINUTES minutes.
FAILED_LOGIN_THRESHOLD = 5
WINDOW_MINUTES = 10


# ---------- Admin login protection ----------
# Block an IP after LOGIN_LOCKOUT_THRESHOLD failed admin logins
# within LOGIN_LOCKOUT_MINUTES minutes.
LOGIN_LOCKOUT_THRESHOLD = 5
LOGIN_LOCKOUT_MINUTES = 5