from pathlib import Path
import zipfile, subprocess, re, json, os, urllib.request, urllib.error

TERMS = {
    "Economía y monedas": ["gold", "coin", "currency", "wallet", "diamond", "balance", "money"],
    "Recompensas": ["reward", "daily", "mission", "claim", "bonus", "gift"],
    "Compras y recargas": ["recharge", "purchase", "billing", "iap", "payment", "order"],
    "Red y servicios": ["websocket", "okhttp", "retrofit", "httpurlconnection", "socket"],
    "Datos de jugador": ["playerdata", "userdata", "userinfo", "account", "profile"],
}
# Coincidencia por palabra/identificador (no por subcadena): "order" ya no matchea "border",
# "coin" no matchea "bitcoin"... y camelCase como "getGoldBalance" sí se detecta.
TERM_RE = {
    cat: re.compile(r"(?<![a-z])(" + "|".join(map(re.escape, terms)) + r")(?![a-z])", re.I)
    for cat, terms in TERMS.items()
}
TEXT_EXT = {".java", ".kt", ".xml", ".json", ".txt", ".smali", ".properties", ".lua", ".js", ".plist", ".cfg"}
MAX_FINDINGS = 500
MAX_EXCERPTS = 8


def safe_text(path, limit=2_000_000):
    try:
        if path.stat().st_size > limit:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""


def _split_camel(line):
    # "getGoldBalance" -> "get Gold Balance" para que el lookbehind/lookahead funcione.
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", line)


def scan_tree(root, progress):
    findings = []
    files = [p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in TEXT_EXT]
    skipped = 0
    for scanned, p in enumerate(files, 1):
        if scanned % 150 == 0:
            progress(f"Buscando referencias: {scanned}/{len(files)} archivos")
        content = safe_text(p)
        if not content:
            skipped += 1
            continue
        lines = content.splitlines()
        norm = [_split_camel(l) for l in lines]
        for category, rx in TERM_RE.items():
            hits, excerpts, total_lines = set(), [], 0
            for i, nl in enumerate(norm):
                found = rx.findall(nl)
                if found:
                    total_lines += 1
                    hits.update(h.lower() for h in found)
                    if len(excerpts) < MAX_EXCERPTS:
                        excerpts.append({"line": i + 1, "text": lines[i].strip()[:350]})
            if hits:
                findings.append({
                    "category": category,
                    "file": str(p.relative_to(root)),
                    "terms": sorted(hits),
                    "matching_lines": total_lines,
                    "excerpts": excerpts,
                })
    # Lo más relevante primero: más términos distintos y más líneas.
    findings.sort(key=lambda f: (len(f["terms"]), f["matching_lines"]), reverse=True)
    return findings, len(files), skipped


def _extract_text_resources(apk_path, dest_root):
    """Extrae solo textos pequeños conservando la ruta (evita que res/a/x.xml pise a res/b/x.xml)."""
    dest_root = dest_root.resolve()
    with zipfile.ZipFile(apk_path) as z:
        for info in z.infolist():
            name = info.filename
            parts = Path(name).parts
            if info.is_dir() or Path(name).suffix.lower() not in TEXT_EXT:
                continue
            if info.file_size > 1_000_000 or ".." in parts or name.startswith("/"):
                continue
            dest = (dest_root / Path(*parts)).resolve()
            if dest_root not in dest.parents:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(z.read(info))


def _has_output(d):
    return any(p.is_file() for p in d.rglob("*"))


def analyze_apk(apk_path, out_dir, jadx_path, progress):
    out_dir.mkdir(parents=True, exist_ok=True)
    source_dir = out_dir / "decoded"
    source_dir.mkdir(exist_ok=True)
    jadx_used = False
    jadx_message = "JADX no configurado; se analizaron recursos y textos incluidos en el APK."
    if jadx_path:
        exe = Path(jadx_path.strip().strip('"'))
        if exe.is_dir():
            exe = exe / "bin" / ("jadx.bat" if os.name == "nt" else "jadx")
        if not exe.exists():
            jadx_message = f"No se encontró JADX en «{exe}». Se analizaron solo recursos de texto."
        else:
            progress("Descompilando código con JADX (puede tardar varios minutos)")
            try:
                result = subprocess.run([str(exe), "-d", str(source_dir), str(apk_path)],
                                        capture_output=True, text=True, timeout=900)
                # JADX devuelve código != 0 cuando algunas clases fallan, pero igual produce salida útil.
                if _has_output(source_dir):
                    jadx_used = True
                    jadx_message = ("Código descompilado con JADX." if result.returncode == 0 else
                                    "Código descompilado con JADX (con errores en algunas clases).")
                else:
                    jadx_message = "JADX no generó salida: " + (result.stderr[-800:] or result.stdout[-800:])
            except subprocess.TimeoutExpired:
                jadx_message = "JADX superó el tiempo máximo (15 min). Se analizaron solo recursos de texto."
            except OSError as e:
                jadx_message = f"No se pudo ejecutar JADX: {e}"
    if not jadx_used:
        progress("Inspeccionando estructura y recursos del APK")
        try:
            _extract_text_resources(apk_path, source_dir)
        except zipfile.BadZipFile:
            raise RuntimeError("El archivo no es un APK válido (no se pudo abrir como ZIP).")
    progress("Clasificando hallazgos")
    findings, scanned, skipped = scan_tree(source_dir, progress)
    counts = {}
    for f in findings:
        counts[f["category"]] = counts.get(f["category"], 0) + 1
    return {
        "apk_name": apk_path.name,
        "jadx_used": jadx_used,
        "status_message": jadx_message,
        "files_scanned": scanned,
        "files_skipped_empty_or_large": skipped,
        "finding_groups": len(findings),
        "category_counts": counts,
        "findings": findings[:MAX_FINDINGS],
        "findings_truncated": len(findings) > MAX_FINDINGS,
        "scope_note": "Los nombres y coincidencias son indicios, no prueba de cómo se calcula el saldo. El análisis estático no demuestra por sí solo si una operación es aceptada por el servidor.",
    }


# ───────────────────────── Ollama ─────────────────────────

DEFAULT_MODEL = "qwen2.5-coder:0.5b"
SYSTEM_PROMPT = ("Sos un analista de software. Respondé en español. Basate exclusivamente en el informe "
                 "proporcionado, citá rutas y fragmentos cuando existan, distinguí hechos de hipótesis y "
                 "reconocé límites. No des instrucciones para falsificar compras, alterar saldos de cuentas, "
                 "explotar servidores ni evadir controles. Podés explicar arquitectura, seguridad defensiva "
                 "y mecanismos legítimos de recompensas.")


def ollama_base():
    host = os.environ.get("OLLAMA_HOST", "127.0.0.1:11434").strip()
    if not host.startswith("http"):
        host = "http://" + host
    return host.rstrip("/")


def ollama_models():
    """Devuelve (lista de modelos instalados, error|None)."""
    try:
        with urllib.request.urlopen(ollama_base() + "/api/tags", timeout=5) as r:
            data = json.loads(r.read().decode())
        return [m["name"] for m in data.get("models", [])], None
    except Exception as e:
        return [], str(e)


def compact_report(report, budget=12000):
    """Resumen que entra completo en el contexto (en vez de cortar el JSON a la mitad)."""
    head = {k: report.get(k) for k in ("apk_name", "jadx_used", "status_message", "files_scanned",
                                        "finding_groups", "category_counts")}
    out = json.dumps(head, ensure_ascii=False)
    lines = [out]
    used = len(out)
    for f in report.get("findings", []):
        ex = " | ".join(f"L{e['line']}: {e['text'][:140]}" for e in f["excerpts"][:3])
        row = f"[{f['category']}] {f['file']} ({', '.join(f['terms'])}) {ex}"
        if used + len(row) > budget:
            lines.append(f"... (se omitieron hallazgos menos relevantes por límite de contexto)")
            break
        lines.append(row)
        used += len(row) + 1
    return "\n".join(lines)


def ask_ollama(report, question, model=None):
    model = (model or os.environ.get("OLLAMA_MODEL") or DEFAULT_MODEL).strip()
    payload = {
        "model": model,
        "stream": False,
        # Sin esto Ollama usa un contexto chico (2k–4k tokens) y descarta el informe en silencio.
        "options": {"num_ctx": int(os.environ.get("OLLAMA_NUM_CTX", "8192")), "temperature": 0.2},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "INFORME:\n" + compact_report(report) + "\n\nPREGUNTA:\n" + question},
        ],
    }
    req = urllib.request.Request(ollama_base() + "/api/chat",
                                 data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=int(os.environ.get("OLLAMA_TIMEOUT", "2550"))) as response:
            data = json.loads(response.read().decode())
            return data.get("message", {}).get("content") or "La IA no devolvió texto."
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise RuntimeError(f"El modelo «{model}» no está descargado. Ejecutá: ollama pull {model}")
        raise RuntimeError(f"Ollama respondió con error HTTP {e.code}.")
    except urllib.error.URLError as e:
        raise RuntimeError(f"No se pudo conectar con Ollama en {ollama_base()}. "
                           f"Verificá que esté ejecutándose. ({e.reason})")
    except TimeoutError:
        raise RuntimeError("Ollama tardó demasiado. Probá un modelo más chico o subí OLLAMA_TIMEOUT.")
