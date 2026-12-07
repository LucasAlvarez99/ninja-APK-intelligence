from pathlib import Path
import zipfile, subprocess, re, json, os, urllib.request, urllib.error

TERMS = {
    "Economía y monedas": ["gold", "coin", "currency", "wallet", "diamond", "balance", "money"],
    "Recompensas": ["reward", "daily", "mission", "claim", "bonus", "gift", "event"],
    "Compras y recargas": ["recharge", "purchase", "billing", "iap", "payment", "order", "shop"],
    "Red y servicios": ["http", "https", "websocket", "request", "response", "api", "socket"],
    "Datos de jugador": ["playerdata", "userdata", "userinfo", "account", "profile"]
}
TEXT_EXT = {".java", ".kt", ".xml", ".json", ".txt", ".smali", ".properties", ".lua", ".js", ".plist", ".cfg"}

def safe_text(path, limit=2_000_000):
    try:
        if path.stat().st_size > limit:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""

def scan_tree(root, progress):
    findings = []
    scanned = 0
    files = [p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in TEXT_EXT]
    total = max(len(files), 1)
    for p in files:
        scanned += 1
        if scanned % 150 == 0:
            progress(f"Buscando referencias: {scanned}/{len(files)} archivos")
        content = safe_text(p)
        if not content:
            continue
        lower = content.lower()
        for category, terms in TERMS.items():
            hits = [t for t in terms if t in lower]
            if hits:
                lines = content.splitlines()
                excerpts = []
                for i, line in enumerate(lines):
                    if any(t in line.lower() for t in hits):
                        excerpts.append({"line": i + 1, "text": line.strip()[:350]})
                        if len(excerpts) >= 8:
                            break
                findings.append({
                    "category": category,
                    "file": str(p.relative_to(root)),
                    "terms": hits,
                    "excerpts": excerpts
                })
    return findings, scanned

def analyze_apk(apk_path, out_dir, jadx_path, progress):
    out_dir.mkdir(parents=True, exist_ok=True)
    source_dir = out_dir / "decoded"
    source_dir.mkdir(exist_ok=True)
    jadx_used = False
    jadx_message = "JADX no configurado; se analizaron recursos y textos incluidos en el APK."
    if jadx_path:
        exe = Path(jadx_path.strip('"'))
        if exe.is_dir():
            exe = exe / ("jadx.bat" if os.name == "nt" else "jadx")
        if exe.exists():
            progress("Descompilando código con JADX")
            result = subprocess.run([str(exe), "-d", str(source_dir), str(apk_path)],
                                    capture_output=True, text=True, timeout=600)
            if result.returncode == 0:
                jadx_used = True
                jadx_message = "Código descompilado correctamente con JADX."
            else:
                jadx_message = "JADX devolvió un error: " + (result.stderr[-1200:] or result.stdout[-1200:])
    if not jadx_used:
        progress("Inspeccionando estructura y recursos del APK")
        with zipfile.ZipFile(apk_path) as z:
            for info in z.infolist():
                # No extraer ejecutables ni rutas arbitrarias; guardar solo textos pequeños.
                name = info.filename
                if info.is_dir() or Path(name).suffix.lower() not in TEXT_EXT:
                    continue
                if info.file_size > 1_000_000 or ".." in Path(name).parts or name.startswith("/"):
                    continue
                try:
                    data = z.read(info)
                    dest = source_dir / Path(name).name
                    dest.write_bytes(data)
                except Exception:
                    pass
    progress("Clasificando hallazgos")
    findings, scanned = scan_tree(source_dir, progress)
    counts = {}
    for f in findings:
        counts[f["category"]] = counts.get(f["category"], 0) + 1
    return {
        "apk_name": apk_path.name,
        "jadx_used": jadx_used,
        "status_message": jadx_message,
        "files_scanned": scanned,
        "finding_groups": len(findings),
        "category_counts": counts,
        "findings": findings[:500],
        "scope_note": "Los nombres y coincidencias son indicios, no prueba de cómo se calcula el saldo. El análisis estático no demuestra por sí solo si una operación es aceptada por el servidor."
    }

def ask_ollama(report, question):
    model = os.environ.get("OLLAMA_MODEL", "qwen2.5-coder:7b")
    payload = {
        "model": model,
        "stream": False,
        "messages": [
            {"role": "system", "content": "Sos un analista de software. Respondé en español. Basate exclusivamente en el informe proporcionado, citá rutas y fragmentos cuando existan, distinguí hechos de hipótesis y reconocé límites. No des instrucciones para falsificar compras, alterar saldos de cuentas, explotar servidores ni evadir controles. Podés explicar arquitectura, seguridad defensiva y mecanismos legítimos de recompensas."},
            {"role": "user", "content": "INFORME:\n" + json.dumps(report, ensure_ascii=False)[:28000] + "\n\nPREGUNTA:\n" + question}
        ]
    }
    req = urllib.request.Request("http://127.0.0.1:11434/api/chat",
        data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=180) as response:
            data = json.loads(response.read().decode())
            return data.get("message", {}).get("content", "La IA no devolvió texto.")
    except urllib.error.URLError as e:
        raise RuntimeError("No se pudo conectar con Ollama. Verificá que esté instalado y ejecutándose en localhost:11434. " + str(e))
