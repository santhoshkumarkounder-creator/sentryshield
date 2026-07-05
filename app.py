# SentryShield  -  Author: Santhoshkumar  (https://github.com/santhoshkumarkounder-creator)
# Licensed under the MIT License.
"""SentryShield - a web-based intrusion-detection dashboard.

A Flask application that lets an authenticated user upload server log files,
runs the SentryLog detection engine over them, stores the results in SQLite,
and presents a live dashboard of alerts.

Run:
    pip install flask
    python seed.py          # create the database + default admin user
    python app.py           # serve on http://127.0.0.1:5000
"""

from __future__ import annotations

import io
import os
from functools import wraps

from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, abort)
from werkzeug.security import check_password_hash

import db
from detection import parse_lines, run_all

app = Flask(__name__)
# In production this should come from an environment variable, not source.
app.secret_key = os.environ.get("SENTRYSHIELD_SECRET", "dev-key-change-me")
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024  # 8 MB upload cap

YEAR = 2026


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.get_user(username)
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(request.args.get("next") or url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    stats = db.dashboard_stats(session["user_id"])
    uploads = db.list_uploads(session["user_id"])
    return render_template("dashboard.html", stats=stats, uploads=uploads)


@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        f = request.files.get("logfile")
        if not f or not f.filename:
            flash("Please choose a log file to upload.", "error")
            return redirect(url_for("upload"))
        raw = f.read().decode("utf-8", errors="replace")
        log_type = request.form.get("type", "auto")
        events = list(parse_lines(io.StringIO(raw), YEAR, log_type))
        if not events:
            flash("No recognisable log lines found. Is this an SSH auth log or "
                  "an Apache/Nginx access log?", "error")
            return redirect(url_for("upload"))
        events.sort(key=lambda e: e.timestamp)
        alerts = run_all(events)
        upload_id = db.save_analysis(session["user_id"], f.filename, events, alerts)
        flash(f"Analysed {len(events)} events - {len(alerts)} alert(s) raised.", "ok")
        return redirect(url_for("results", upload_id=upload_id))
    return render_template("upload.html")


@app.route("/results/<int:upload_id>")
@login_required
def results(upload_id):
    up = db.get_upload(upload_id)
    if not up or up["user_id"] != session["user_id"]:
        abort(404)
    alerts = db.alerts_for_upload(upload_id)
    return render_template("results.html", upload=up, alerts=alerts)


@app.route("/demo")
@login_required
def demo():
    """Load the bundled sample attack logs so the dashboard fills instantly."""
    here = os.path.dirname(os.path.abspath(__file__))
    total_events = total_alerts = 0
    last_id = None
    for name in ("auth.log", "access.log"):
        path = os.path.join(here, "sample_logs", name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            events = list(parse_lines(fh, YEAR, "auto"))
        events.sort(key=lambda e: e.timestamp)
        alerts = run_all(events)
        last_id = db.save_analysis(session["user_id"], f"demo/{name}", events, alerts)
        total_events += len(events)
        total_alerts += len(alerts)
    flash(f"Loaded demo logs: {total_events} events, {total_alerts} alerts.", "ok")
    return redirect(url_for("dashboard"))


@app.context_processor
def inject_globals():
    return {"current_user": session.get("username")}


if __name__ == "__main__":
    db.init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
