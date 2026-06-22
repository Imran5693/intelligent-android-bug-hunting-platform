import os
import secrets
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.utils import secure_filename

from ai.ollama_service import analyze_findings
from database import (
    create_scan,
    get_dashboard_stats,
    get_scan,
    init_db,
    list_recent_scans,
    save_ai_summary,
    save_findings,
    verify_user,
)
from scanners.apk_scanner import scan_apk
from scanners.device_scanner import detect_devices, scan_device


BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "instance" / "uploads"


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.getenv("SECRET_KEY", secrets.token_hex(32)),
        MAX_CONTENT_LENGTH=200 * 1024 * 1024,
        UPLOAD_FOLDER=str(UPLOAD_DIR),
        OLLAMA_MODEL=os.getenv("OLLAMA_MODEL", "qwen2.5-coder:14b"),
    )
    if test_config:
        app.config.update(test_config)

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    init_db()

    def login_required(view):
        @wraps(view)
        def wrapped_view(**kwargs):
            if "user" not in session:
                return redirect(url_for("login"))
            return view(**kwargs)

        return wrapped_view

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if verify_user(username, password):
                session.clear()
                session["user"] = username
                return redirect(url_for("dashboard"))
            flash("Invalid username or password.", "danger")
        return render_template("login.html")

    @app.get("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def dashboard():
        return render_template(
            "dashboard.html",
            devices=detect_devices(),
            scans=list_recent_scans(),
            stats=get_dashboard_stats(),
        )

    @app.post("/scan/device")
    @login_required
    def start_device_scan():
        serial = request.form.get("serial", "").strip()
        if not serial:
            flash("Select a connected Android device first.", "warning")
            return redirect(url_for("dashboard"))

        scan_id = create_scan("device", serial, session["user"])
        try:
            findings, metadata = scan_device(serial)
            save_findings(scan_id, findings, metadata, status="completed")
            flash("Device scan completed.", "success")
        except Exception as exc:
            save_findings(scan_id, [], {"error": str(exc)}, status="failed")
            flash(f"Device scan failed: {exc}", "danger")
        return redirect(url_for("scan_result", scan_id=scan_id))

    @app.route("/scan/apk", methods=["GET", "POST"])
    @login_required
    def upload_apk():
        if request.method == "POST":
            uploaded = request.files.get("apk")
            if not uploaded or not uploaded.filename:
                flash("Choose an APK file.", "warning")
                return redirect(url_for("upload_apk"))
            if Path(uploaded.filename).suffix.lower() != ".apk":
                flash("Only .apk files are accepted.", "danger")
                return redirect(url_for("upload_apk"))

            safe_name = secure_filename(uploaded.filename)
            stored_name = f"{secrets.token_hex(8)}-{safe_name}"
            destination = UPLOAD_DIR / stored_name
            uploaded.save(destination)
            scan_id = create_scan("apk", safe_name, session["user"])
            try:
                findings, metadata = scan_apk(destination)
                save_findings(scan_id, findings, metadata, status="completed")
                flash("APK scan completed.", "success")
            except Exception as exc:
                save_findings(scan_id, [], {"error": str(exc)}, status="failed")
                flash(f"APK scan failed: {exc}", "danger")
            return redirect(url_for("scan_result", scan_id=scan_id))
        return render_template("apk_upload.html")

    @app.get("/scan/<int:scan_id>")
    @login_required
    def scan_result(scan_id):
        scan = get_scan(scan_id)
        if not scan:
            return render_template("404.html"), 404
        return render_template("scan_detail.html", scan=scan)

    @app.post("/scan/<int:scan_id>/ai")
    @login_required
    def run_ai_analysis(scan_id):
        scan = get_scan(scan_id)
        if not scan:
            return render_template("404.html"), 404
        try:
            analysis = analyze_findings(scan, app.config["OLLAMA_MODEL"])
            save_ai_summary(scan_id, analysis)
            if request.is_json or request.headers.get("X-Requested-With") == "fetch":
                return jsonify({"ok": True, "analysis": analysis})
            flash("Local AI analysis completed.", "success")
        except Exception as exc:
            if request.is_json or request.headers.get("X-Requested-With") == "fetch":
                return jsonify({"ok": False, "error": str(exc)}), 503
            flash(f"Ollama analysis failed: {exc}", "danger")
        return redirect(url_for("scan_result", scan_id=scan_id))

    @app.get("/report/<int:scan_id>")
    @login_required
    def report(scan_id):
        scan = get_scan(scan_id)
        if not scan:
            return render_template("404.html"), 404
        return render_template("report.html", scan=scan)

    @app.errorhandler(413)
    def too_large(_error):
        flash("The APK is larger than the 200 MB prototype limit.", "danger")
        return redirect(url_for("upload_apk"))

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
