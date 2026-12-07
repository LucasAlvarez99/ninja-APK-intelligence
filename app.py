from flask import Flask, render_template, request, jsonify, send_file
from pathlib import Path
import json, os, re, uuid, threading, shutil
from analyzer import analyze_apk, ask_ollama, ollama_models, ollama_base, DEFAULT_MODEL

BASE = Path(__file__).resolve().parent
UPLOADS = BASE / "uploads"
REPORTS = BASE / "reports"
UPLOADS.mkdir(exist_ok=True)
REPORTS.mkdir(exist_ok=True)

app = Flask(__name__)
MAX_MB = int(os.environ.get("MAX_UPLOAD_MB", "2048"))
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024
jobs = {}
lock = threading.Lock()

@app.errorhandler(413)
def too_large(_e):
    return jsonify(error=f"El APK supera el máximo de {MAX_MB} MB. Subí MAX_UPLOAD_MB (ej.: set MAX_UPLOAD_MB=4096) y reiniciá."), 413


@app.errorhandler(500)
def server_error(_e):
    return jsonify(error="Error interno del servidor. Revisá la consola de start.bat."), 500


@app.get("/favicon.ico")
def favicon():
    return "", 204


@app.get("/")
def index():
    return render_template("index.html")

@app.post("/api/analyze")
def start_analysis():
    f = request.files.get("apk")
    if not f or not f.filename.lower().endswith(".apk"):
        return jsonify(error="Seleccioná un archivo .apk válido."), 400
    job_id = uuid.uuid4().hex[:12]
    apk_path = UPLOADS / f"{job_id}.apk"
    f.save(apk_path)
    jadx_path = request.form.get("jadx_path", "").strip()
    job = {"id": job_id, "status": "running", "stage": "Preparando análisis", "error": None, "report": None}
    with lock:
        jobs[job_id] = job

    def worker():
        try:
            def progress(stage):
                with lock:
                    jobs[job_id]["stage"] = stage
            report = analyze_apk(apk_path, REPORTS / job_id, jadx_path, progress)
            report_path = REPORTS / job_id / "report.json"
            report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
            with lock:
                jobs[job_id].update(status="done", stage="Análisis terminado", report=report)
        except Exception as e:
            with lock:
                jobs[job_id].update(status="error", stage="Error", error=str(e))
        finally:
            # El APK ya no se necesita: no dejar copias acumulándose en disco.
            apk_path.unlink(missing_ok=True)
            shutil.rmtree(REPORTS / job_id / "decoded", ignore_errors=True)
    threading.Thread(target=worker, daemon=True).start()
    return jsonify(job_id=job_id)

@app.get("/api/status/<job_id>")
def status(job_id):
    with lock:
        job = jobs.get(job_id)
        if job and job["status"] != "done":
            job = {k: v for k, v in job.items() if k != "report"}
    if not job:
        return jsonify(error="Análisis no encontrado."), 404
    return jsonify(job)


@app.get("/api/ollama")
def ollama_status():
    models, err = ollama_models()
    return jsonify(ok=err is None, host=ollama_base(), models=models, error=err,
                   default=os.environ.get("OLLAMA_MODEL", DEFAULT_MODEL))

@app.post("/api/ask/<job_id>")
def ask(job_id):
    with lock:
        job = jobs.get(job_id)
    if not job or job.get("status") != "done":
        return jsonify(error="Primero terminá el análisis."), 400
    body = request.get_json(silent=True) or {}
    question = str(body.get("question", "")).strip()
    model = str(body.get("model", "")).strip() or None
    if not question:
        return jsonify(error="Escribí una pregunta."), 400
    try:
        answer = ask_ollama(job["report"], question, model)
        return jsonify(answer=answer)
    except Exception as e:
        return jsonify(error=str(e)), 502

@app.get("/api/report/<job_id>")
def download_report(job_id):
    if not re.fullmatch(r"[0-9a-f]{12}", job_id):
        return jsonify(error="Identificador inválido."), 400
    p = REPORTS / job_id / "report.json"
    if not p.exists():
        return jsonify(error="Informe no disponible."), 404
    return send_file(p, as_attachment=True, download_name=f"ninja-apk-report-{job_id}.json")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5055, debug=False)
