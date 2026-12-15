import io, time, zipfile, json
import pytest


@pytest.fixture
def client(tmp_path, monkeypatch):
    import app as A
    monkeypatch.setattr(A, "UPLOADS", tmp_path / "up"); monkeypatch.setattr(A, "REPORTS", tmp_path / "rep")
    (tmp_path / "up").mkdir(); (tmp_path / "rep").mkdir()
    return A.app.test_client()


def apk_bytes(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, d in files.items(): z.writestr(n, d)
    b.seek(0); return b


def wait(client, jid, timeout=15):
    for _ in range(int(timeout / 0.2)):
        d = client.get(f"/api/status/{jid}").json
        if d["status"] not in ("queued", "running"): return d
        time.sleep(0.2)
    raise AssertionError("timeout")


def test_flujo_completo_y_limpieza(client, tmp_path):
    jid = client.post("/api/analyze", data={"apk": (apk_bytes({"a.txt": "daily reward"}), "t.apk")}).json["job_id"]
    assert wait(client, jid)["status"] == "done"
    rep = client.get(f"/api/result/{jid}").json
    assert rep["findings"][0]["id"] == "F1"
    assert list((tmp_path / "up").iterdir()) == []                      # el APK se borra
    assert not (tmp_path / "rep" / jid / "decoded").exists()


def test_apk_invalido_da_error_json(client):
    jid = client.post("/api/analyze", data={"apk": (io.BytesIO(b"xx"), "a.apk")}).json["job_id"]
    d = wait(client, jid)
    assert d["status"] == "error" and "APK válido" in d["error"]


def test_extension_incorrecta(client):
    assert client.post("/api/analyze", data={"apk": (io.BytesIO(b"x"), "a.zip")}).status_code == 400


def test_413_es_json(client):
    import app as A
    A.app.config["MAX_CONTENT_LENGTH"] = 100
    try:
        r = client.post("/api/analyze", data={"apk": (io.BytesIO(b"0" * 5000), "a.apk")})
        assert r.status_code == 413 and "máximo" in r.json["error"]
    finally:
        A.app.config["MAX_CONTENT_LENGTH"] = A.MAX_MB * 1024 * 1024


def test_job_id_invalido(client):
    assert client.get("/api/report/..").status_code in (400, 404)
    assert client.get("/api/status/zzz").status_code == 404


def test_estado_persiste_tras_reinicio(client):
    import app as A
    jid = client.post("/api/analyze", data={"apk": (apk_bytes({"a.txt": "x"}), "t.apk")}).json["job_id"]
    wait(client, jid)
    A.jobs.clear()                                                       # simula reinicio
    assert client.get(f"/api/status/{jid}").json["status"] == "done"


def test_cancelar_en_cola(client):
    import app as A, threading
    A.cancels["abc123abc123"] = threading.Event()
    assert client.post("/api/cancel/abc123abc123").json["ok"]
    assert client.post("/api/cancel/ffffffffffff").status_code == 404


def test_ollama(client, fake_ollama):
    jid = client.post("/api/analyze", data={"apk": (apk_bytes({"a.txt": "gold balance"}), "t.apk")}).json["job_id"]
    wait(client, jid)
    assert client.get("/api/ollama").json["models"] == ["qwen2.5-coder:7b"]
    assert client.post(f"/api/ask/{jid}", json={"question": "¿qué menciona gold?"}).json["answer"] == "ok"
    body = fake_ollama["body"]
    assert body["options"]["num_ctx"] == 8192 and "[F1]" in body["messages"][1]["content"]   # contexto recuperado, con ids
    err = client.post(f"/api/ask/{jid}", json={"question": "hola", "model": "no-existe"})
    assert err.status_code == 502 and "ollama pull no-existe" in err.json["error"]


def test_retrieval_prioriza_lo_relevante():
    import llm
    rep = {"apk_name": "x.apk", "notes": ["límite X"], "scope_note": "indicios", "tools": ["androguard"],
           "rules": [{"id": "R1", "rule": "A", "severity": "alta", "confidence": "alta", "title": "Debuggable", "detail": "d", "why": "w", "evidence": []}],
           "findings": [{"id": "F1", "category": "Red", "file": "net.xml", "terms": ["okhttp"], "matching_lines": 1, "excerpts": [{"line": 1, "text": "okhttp"}]},
                        {"id": "F2", "category": "Economía", "file": "eco.xml", "terms": ["gold"], "matching_lines": 1, "excerpts": [{"line": 1, "text": "gold"}]}],
           "urls": [], "app": {"permissions": [{"name": "android.permission.CAMERA", "dangerous": True}]}}
    ctx = llm.build_context(rep, "¿qué permisos pide?")
    assert "[P]" in ctx and "[F2]" not in ctx and "límite X" in ctx
