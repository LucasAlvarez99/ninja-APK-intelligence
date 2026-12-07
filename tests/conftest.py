import os, sys, threading, json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
# APK real opcional para los tests de integración: set NINJA_TEST_APK=C:\ruta\algo.apk
REAL_APK = os.environ.get("NINJA_TEST_APK")


@pytest.fixture
def fake_ollama(monkeypatch):
    """Servidor Ollama simulado: devuelve el prompt recibido para poder inspeccionarlo."""
    seen = {}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            self.send_response(200); self.end_headers()
            self.wfile.write(json.dumps({"models": [{"name": "qwen2.5-coder:7b"}]}).encode())
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen["body"] = body
            if body["model"] == "no-existe":
                self.send_response(404); self.end_headers(); return
            self.send_response(200); self.end_headers()
            self.wfile.write(json.dumps({"message": {"content": "ok"}}).encode())

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("OLLAMA_HOST", f"127.0.0.1:{srv.server_port}")
    yield seen
    srv.shutdown()
