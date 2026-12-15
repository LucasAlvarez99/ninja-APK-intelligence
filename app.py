from flask import Flask, render_template, request, jsonify, send_file
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from logging.handlers import RotatingFileHandler
import json, os, re, time, uuid, threading, shutil, logging

import analyzer
from analyzer import analyze_apk, Cancelled
from llm import ask_ollama, ollama_models, ollama_base, DEFAULT_MODEL

BASE = Path(__file__).resolve().parent
UPLOADS, REPORTS, LOGS = BASE / "uploads", BASE / "reports", BASE / "logs"
for d in (UPLOADS, REPORTS, LOGS):
    d.mkdir(exist_ok=True)

MAX_MB = int(os.environ.get("MAX_UPLOAD_MB", "2048"))
MAX_JOBS = max(1, int(os.environ.get("MAX_JOBS", "1")))            # análisis simultáneos
RETENTION_DAYS = int(os.environ.get("REPORT_RETENTION_DAYS", "30"))  # los informes se borran pasado este tiempo
ID_RE = re.compile(r"[0-9a-f]{12}")

handler = RotatingFileHandler(LOGS / "ninja.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")
handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
log = logging.getLogger("ninja")
log.setLevel(logging.INFO)
log.addHandler(handler)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024
executor = ThreadPoolExecutor(max_workers=MAX_JOBS)
jobs, cancels, lock = {}, {}, threading.Lock()


# ───────────── persistencia y retención ─────────────

def job_file(job_id):
    return REPORTS / job_id / "job.json"


def save_job(job):
    (REPORTS / job["id"]).mkdir(exist_ok=True)
    job_file(job["id"]).write_text(json.dumps(job, ensure_ascii=False), encoding="utf-8")


def get_job(job_id):
    with lock:
        if job_id in jobs:
            return dict(jobs[job_id])
    p = job_file(job_id)
    if p.exists():
        job = json.loads(p.read_text(encoding="utf-8"))
        if job.get("status") in ("running", "queued"):      # el servidor se reinició mientras corría
            job.update(status="error", stage="Interrumpido", error="El análisis se interrumpió porque la aplicación se reinició.")
        return job
    return None


def update_job(job_id, **fields):
    with lock:
        jobs[job_id].update(fields)
        snapshot = dict(jobs[job_id])
    save_job(snapshot)


def purge_old_files():
    """Política: informes {RETENTION_DAYS} días; APKs subidos (temporales) 1 día."""
    now = time.time()
    for d in REPORTS.iterdir():
        if d.is_dir() and now - d.stat().st_mtime > RETENTION_DAYS * 86400:
            shutil.rmtree(d, ignore_errors=True)
            log.info("Informe %s eliminado por antigüedad", d.name)
    for f in UPLOADS.glob("*.apk"):
        if now - f.stat().st_mtime > 86400:
            f.unlink(missing_ok=True)


purge_old_files()


# ───────────── errores en JSON ─────────────

@app.errorhandler(413)
def too_large(_e):
    return jsonify(error=f"El APK supera el máximo de {MAX_MB} MB. Subí MAX_UPLOAD_MB (ej.: set MAX_UPLOAD_MB=4096) y reiniciá."), 413


@app.errorhandler(500)
def server_error(_e):
    return jsonify(error="Error interno del servidor. Revisá logs/ninja.log."), 500


@app.get("/favicon.ico")
def favicon():
    return "", 204


@app.get("/")
def index():
    return render_template("index.html")


# ───────────── análisis ─────────────

def run_job(job_id, apk_path, jadx_path):
    cancel = cancels[job_id]
    if cancel.is_set():
        update_job(job_id, status="cancelled", stage="Cancelado")
        apk_path.unlink(missing_ok=True)
        return
    update_job(job_id, status="running", stage="Preparando análisis")
    started = time.time()
    try:
        def progress(stage):
            update_job(job_id, stage=stage)

        report = analyze_apk(apk_path, REPORTS / job_id, jadx_path, progress, cancel)
        report["elapsed_seconds"] = round(time.time() - started, 1)
        (REPORTS / job_id / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        update_job(job_id, status="done", stage="Análisis terminado")
        log.info("Job %s terminado en %.1fs (%s)", job_id, report["elapsed_seconds"], ",".join(report["tools"]) or "sin herramientas")
    except Cancelled:
        update_job(job_id, status="cancelled", stage="Cancelado")
        log.info("Job %s cancelado", job_id)
    except Exception as e:
        log.exception("Job %s falló", job_id)
        update_job(job_id, status="error", stage="Error", error=str(e))
    finally:
        apk_path.unlink(missing_ok=True)
        shutil.rmtree(REPORTS / job_id / "decoded", ignore_errors=True)


@app.post("/api/analyze")
def start_analysis():
    f = request.files.get("apk")
    if not f or not f.filename.lower().endswith(".apk"):
        return jsonify(error="Seleccioná un archivo .apk válido."), 400
    job_id = uuid.uuid4().hex[:12]
    apk_path = UPLOADS / f"{job_id}.apk"
    f.save(apk_path)
    job = {"id": job_id, "status": "queued", "stage": "En cola", "error": None,
           "apk_name": Path(f.filename).name, "apk_size": apk_path.stat().st_size, "created": int(time.time())}
    with lock:
        jobs[job_id] = job
        cancels[job_id] = threading.Event()
    save_job(job)
    log.info("Job %s encolado (%s, %d bytes)", job_id, job["apk_name"], job["apk_size"])
    executor.submit(run_job, job_id, apk_path, request.form.get("jadx_path", "").strip())
    return jsonify(job_id=job_id)


@app.get("/api/status/<job_id>")
def status(job_id):
    job = get_job(job_id) if ID_RE.fullmatch(job_id) else None
    if not job:
        return jsonify(error="Análisis no encontrado."), 404
    return jsonify(job)


@app.post("/api/cancel/<job_id>")
def cancel(job_id):
    ev = cancels.get(job_id)
    if not ev:
        return jsonify(error="No hay un análisis activo con ese identificador."), 404
    ev.set()
    return jsonify(ok=True)


def load_report(job_id):
    if not ID_RE.fullmatch(job_id):
        return None
    p = REPORTS / job_id / "report.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


@app.get("/api/result/<job_id>")
def result(job_id):
    report = load_report(job_id)
    if not report:
        return jsonify(error="Informe no disponible."), 404
    return jsonify(report)


@app.post("/api/ask/<job_id>")
def ask(job_id):
    report = load_report(job_id)
    if not report:
        return jsonify(error="Primero terminá el análisis."), 400
    body = request.get_json(silent=True) or {}
    question = str(body.get("question", "")).strip()
    model = str(body.get("model", "")).strip() or None
    if not question:
        return jsonify(error="Escribí una pregunta."), 400
    try:
        return jsonify(answer=ask_ollama(report, question, model))
    except Exception as e:
        return jsonify(error=str(e)), 502


@app.get("/api/ollama")
def ollama_status():
    models, err = ollama_models()
    return jsonify(ok=err is None, host=ollama_base(), models=models, error=err,
                   default=os.environ.get("OLLAMA_MODEL", DEFAULT_MODEL))


@app.get("/api/report/<job_id>")
def download_report(job_id):
    if not ID_RE.fullmatch(job_id):
        return jsonify(error="Identificador inválido."), 400
    p = REPORTS / job_id / "report.json"
    if not p.exists():
        return jsonify(error="Informe no disponible."), 404
    return send_file(p, as_attachment=True, download_name=f"ninja-apk-report-{job_id}.json")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5055, debug=False, threaded=True)
