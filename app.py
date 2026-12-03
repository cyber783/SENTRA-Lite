import hmac
import os
import secrets
import uuid
from functools import wraps

from flask import (Flask, abort, flash, redirect, render_template,
                   request, session, url_for)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

import config
from db import get_connection
import login_guard
import login_guard
from services import repository
from services.detector import detect_repeated_failures
from services.log_parser import parse_log_text
from services.upload_validator import validate_upload

app = Flask(__name__)
app.config.from_object(config)   # loads SECRET_KEY, upload limits, detection settings


# =====================================================================
# Security helpers
# =====================================================================
def get_csrf_token():
    """Create one secret token per session and reuse it."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": get_csrf_token}   # lets templates call csrf_token()


@app.before_request
def check_csrf():
    """Runs before every request. Reject any POST without the right token."""
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        saved = session.get("csrf_token", "")
        if not saved or not hmac.compare_digest(sent.encode(), saved.encode()):
            abort(400)


@app.after_request
def add_security_headers(response):
    """Extra browser protections added to every response."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"   # browsers must not keep private pages
    return response


def login_required(view):
    """Decorator: only logged-in admins may open the page."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "admin_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


# =====================================================================
# Safe error pages (no technical details are shown to the user)
# =====================================================================
ERROR_MESSAGES = {
    400: "The request could not be processed. Please reload the page and try again.",
    404: "The page you asked for was not found.",
    405: "That action is not allowed here.",
    413: "The uploaded file is too large.",
}


@app.errorhandler(HTTPException)
def handle_http_error(error):
    code = error.code or 500
    message = ERROR_MESSAGES.get(code, "Something went wrong on our side. Please try again.")
    return render_template("error.html", code=code, message=message), code


def remove_file_quietly(path):
    try:
        os.remove(path)
    except OSError:
        pass


# =====================================================================
# Login and logout
# =====================================================================
@app.route("/")
def index():
    if "admin_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ip = request.remote_addr or "unknown"
        threshold = app.config["LOGIN_LOCKOUT_THRESHOLD"]
        minutes = app.config["LOGIN_LOCKOUT_MINUTES"]

        conn = get_connection()
        try:
            # Refuse the attempt before checking the password at all
            if login_guard.is_locked(conn, ip, threshold, minutes):
                flash("Too many failed attempts from this device. "
                      "Please wait {} minutes and try again.".format(minutes), "error")
                return render_template("login.html"), 429

            admin = conn.execute(
                "SELECT admin_id, username, password_hash "
                "FROM admins WHERE username = ?",
                (username,),
            ).fetchone()
            ok = admin is not None and check_password_hash(admin["password_hash"], password)
            login_guard.record_attempt(conn, ip, username, ok)   # every attempt is recorded
        finally:
            conn.close()

        if ok:
            session.clear()                       # start a fresh session
            session["admin_id"] = admin["admin_id"]
            session["username"] = admin["username"]
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# =====================================================================
# Dashboard
# =====================================================================
@app.route("/dashboard")
@login_required
def dashboard():
    conn = get_connection()
    try:
        data = repository.get_dashboard_data(conn)
        data["login_alerts"] = login_guard.suspicious_logins(
            conn, app.config["LOGIN_LOCKOUT_THRESHOLD"], app.config["LOGIN_LOCKOUT_MINUTES"])
    finally:
        conn.close()
    return render_template("dashboard.html", data=data)

# =====================================================================
# Upload, parse and detect
# =====================================================================
@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        return handle_upload()

    conn = get_connection()
    try:
        files = repository.list_files(conn)
    finally:
        conn.close()
    return render_template(
        "upload.html",
        files=files,
        threshold=app.config["FAILED_LOGIN_THRESHOLD"],
        window=app.config["WINDOW_MINUTES"],
        max_mb=app.config["MAX_UPLOAD_BYTES"] // (1024 * 1024),
    )


def handle_upload():
    """Validate -> parse -> detect -> save. Any failed step stops the upload."""
    file = request.files.get("logfile")
    if file is None or not file.filename:
        flash("Please choose a file to upload.", "error")
        return redirect(url_for("upload"))

    # Step 1: clean the file name and read the content (never more than the limit + 1 byte)
    original_name = secure_filename(file.filename)
    raw = file.read(app.config["MAX_UPLOAD_BYTES"] + 1)

    # Step 2: validate type, size, encoding
    text, error = validate_upload(
        original_name, raw,
        app.config["ALLOWED_EXTENSIONS"],
        app.config["MAX_UPLOAD_BYTES"],
        app.config["MAX_UPLOAD_LINES"],
    )
    if error:
        flash(error, "error")
        return redirect(url_for("upload"))

    # Step 3: parse every line and keep only valid ones
    events, invalid = parse_log_text(text)
    if not events:
        flash("No valid log lines were found. Please check the log format.", "error")
        return redirect(url_for("upload"))

    # Step 4: apply the detection rule
    new_alerts = detect_repeated_failures(
        events,
        app.config["FAILED_LOGIN_THRESHOLD"],
        app.config["WINDOW_MINUTES"],
    )

    # Step 5: keep a copy of the file under a random name, then save results to the database
    extension = os.path.splitext(original_name.lower())[1]
    stored_name = uuid.uuid4().hex + extension
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    stored_path = os.path.join(app.config["UPLOAD_FOLDER"], stored_name)
    with open(stored_path, "wb") as saved_file:
        saved_file.write(raw)

    conn = get_connection()
    try:
        repository.store_analysis(
            conn, session["admin_id"], original_name, stored_name,
            events, len(invalid), new_alerts,
        )
    except Exception:
        remove_file_quietly(stored_path)
        raise
    finally:
        conn.close()

    flash("Processed {} valid line(s) from {}. {} alert(s) created.".format(
        len(events), original_name, len(new_alerts)), "success")
    if invalid:
        preview = ", ".join("line {} ({})".format(n, reason) for n, reason in invalid[:3])
        flash("Skipped {} invalid line(s): {}{}".format(
            len(invalid), preview, " ..." if len(invalid) > 3 else ""), "info")
    return redirect(url_for("upload"))


@app.route("/files/<int:file_id>/delete", methods=["POST"])
@login_required
def delete_file(file_id):
    conn = get_connection()
    try:
        stored_name = repository.delete_file(conn, file_id)
    finally:
        conn.close()
    if stored_name is None:
        abort(404)
    remove_file_quietly(os.path.join(app.config["UPLOAD_FOLDER"], os.path.basename(stored_name)))
    flash("Log file deleted together with its events and alerts.", "success")
    return redirect(url_for("upload"))


# =====================================================================
# Alerts
# =====================================================================
@app.route("/alerts")
@login_required
def alerts_page():
    status = request.args.get("status", "")
    if status not in repository.ALERT_STATUSES:
        status = ""                               # unknown filter -> show all

    conn = get_connection()
    try:
        rows = repository.list_alerts(conn, status)
        counts = repository.alert_status_counts(conn)
    finally:
        conn.close()
    return render_template(
        "alerts.html", alerts=rows, counts=counts,
        current=status, statuses=repository.ALERT_STATUSES,
    )


@app.route("/alerts/<int:alert_id>/status", methods=["POST"])
@login_required
def update_alert(alert_id):
    status = request.form.get("status", "")
    if status not in repository.ALERT_STATUSES:
        abort(400)

    conn = get_connection()
    try:
        changed = repository.update_alert_status(conn, alert_id, status)
    finally:
        conn.close()
    if changed == 0:
        abort(404)

    flash("Alert #{} marked as {}.".format(alert_id, status), "success")
    current = request.form.get("current", "")
    if current not in repository.ALERT_STATUSES:
        current = None
    return redirect(url_for("alerts_page", status=current))


if __name__ == "__main__":
    app.run(debug=True)
