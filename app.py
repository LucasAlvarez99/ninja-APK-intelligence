from flask import Flask, render_template, request, jsonify, send_file
from pathlib import Path
import json, os, uuid, threading
from analyzer import analyze_apk, ask_ollama

BASE = Path(__file__).resolve().parent
UPLOADS = BASE / "uploads"
REPORTS = BASE / "reports"
UPLOADS.mkdir(exist_ok=True)
REPORTS.mkdir(exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 250 * 1024 * 1024
jobs = {}
lock = threading.Lock()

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
    threading.Thread(target=worker, daemon=True).start()
    return jsonify(job_id=job_id)

@app.get("/api/status/<job_id>")
def status(job_id):
    with lock:
        job = jobs.get(job_id)
    if not job:
        return jsonify(error="Análisis no encontrado."), 404
    return jsonify(job)

@app.post("/api/ask/<job_id>")
def ask(job_id):
    with lock:
        job = jobs.get(job_id)
    if not job or job.get("status") != "done":
        return jsonify(error="Primero terminá el análisis."), 400
    question = (request.json or {}).get("question", "").strip()
    if not question:
        return jsonify(error="Escribí una pregunta."), 400
    try:
        answer = ask_ollama(job["report"], question)
        return jsonify(answer=answer)
    except Exception as e:
        return jsonify(error=str(e)), 502

@app.get("/api/report/<job_id>")
def download_report(job_id):
    p = REPORTS / job_id / "report.json"
    if not p.exists():
        return jsonify(error="Informe no disponible."), 404
    return send_file(p, as_attachment=True, download_name=f"ninja-apk-report-{job_id}.json")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5055, debug=False)
