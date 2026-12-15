from pathlib import Path, PurePosixPath
import zipfile, subprocess, re, os, time, logging
from collections import defaultdict

import apkinfo

log = logging.getLogger("ninja")

TERMS = {
    "Economía y monedas": ["gold", "coin", "currency", "wallet", "diamond", "balance", "money"],
    "Recompensas": ["reward", "daily", "mission", "claim", "bonus", "gift"],
    "Compras y recargas": ["recharge", "purchase", "billing", "iap", "payment", "order"],
    "Red y servicios": ["websocket", "okhttp", "retrofit", "httpurlconnection", "socket"],
    "Datos de jugador": ["playerdata", "userdata", "userinfo", "account", "profile"],
}
# Coincidencia por palabra/identificador, no por subcadena ("order" no matchea "border").
TERM_RE = {
    cat: re.compile(r"(?<![a-z])(" + "|".join(map(re.escape, terms)) + r")(?![a-z])", re.I)
    for cat, terms in TERMS.items()
}
TEXT_EXT = {".java", ".kt", ".xml", ".json", ".txt", ".smali", ".properties", ".lua", ".js", ".plist", ".cfg"}
MAX_FINDINGS = 500
MAX_EXCERPTS = 8

# Límites contra APKs malformados o bombas ZIP (todos configurables por entorno).
LIMITS = {
    "max_entries": int(os.environ.get("NINJA_MAX_ENTRIES", "150000")),
    "max_text_files": int(os.environ.get("NINJA_MAX_TEXT_FILES", "30000")),
    "max_total_text_bytes": int(os.environ.get("NINJA_MAX_TEXT_MB", "400")) * 1024 * 1024,
    "max_file_bytes": 1_000_000,
    "max_ratio": 200,
}
JADX_TIMEOUT = int(os.environ.get("JADX_TIMEOUT", "900"))


class Cancelled(Exception):
    pass


def safe_text(path, limit=2_000_000):
    try:
        if path.stat().st_size > limit:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""


def _split_camel(line):
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", line)


class Indicators:
    """Acumula URLs y secretos (redactados) mientras se recorren textos."""
    def __init__(self):
        self.urls, self.secrets, self._seen = {}, [], set()

    def feed(self, text, source):
        apkinfo.find_urls(text, source, self.urls)
        apkinfo.find_secrets(text, source, self.secrets, self._seen)


def _scan_lines(lines, source, findings):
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
            findings.append({"category": category, "file": source, "terms": sorted(hits),
                             "matching_lines": total_lines, "excerpts": excerpts})


def scan_tree(root, progress, ind):
    findings, skipped = [], 0
    files = [p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in TEXT_EXT]
    for scanned, p in enumerate(files, 1):
        if scanned % 150 == 0:
            progress(f"Buscando referencias: {scanned}/{len(files)} archivos")
        content = safe_text(p)
        if not content:
            skipped += 1
            continue
        rel = str(p.relative_to(root))
        ind.feed(content, rel)
        _scan_lines(content.splitlines(), rel, findings)
    return findings, len(files), skipped


def scan_strings(label, strings, findings, ind):
    """Strings de DEX o resources.arsc (formato binario, que no se puede leer como texto)."""
    ind.feed("\n".join(strings), label)
    _scan_lines(strings, label, findings)
    for f in findings:
        if f["file"] == label:
            f["kind"] = "strings"


def extract_text_resources(apk_path, dest_root, notes):
    """Extrae textos conservando rutas y con límites. XML binario se decodifica a texto."""
    from androguard.core.axml import AXMLPrinter
    dest_root = dest_root.resolve()
    stats, total = defaultdict(int), 0
    with zipfile.ZipFile(apk_path) as z:
        infos = z.infolist()
        if len(infos) > LIMITS["max_entries"]:
            raise RuntimeError(f"El APK tiene {len(infos)} entradas (máximo {LIMITS['max_entries']}); se rechaza por seguridad.")
        for info in infos:
            name = info.filename
            p = PurePosixPath(name)
            if info.is_dir() or p.suffix.lower() not in TEXT_EXT:
                continue
            if ".." in p.parts or name.startswith("/") or "\\" in name:
                stats["rutas inseguras omitidas"] += 1
                continue
            if info.file_size > LIMITS["max_file_bytes"]:
                stats["archivos de texto demasiado grandes"] += 1
                continue
            if info.compress_size and info.file_size > 100_000 and info.file_size / info.compress_size > LIMITS["max_ratio"]:
                stats["ratio de compresión sospechoso"] += 1
                continue
            if stats["extraídos"] >= LIMITS["max_text_files"] or total + info.file_size > LIMITS["max_total_text_bytes"]:
                stats["omitidos por límite total"] += 1
                continue
            try:
                with z.open(info) as fh:
                    data = fh.read(LIMITS["max_file_bytes"] + 1)   # no confiar en file_size declarado
            except Exception:
                stats["errores de lectura"] += 1
                continue
            if len(data) > LIMITS["max_file_bytes"]:
                stats["archivos que superaban su tamaño declarado"] += 1
                continue
            if p.suffix.lower() == ".xml" and data[:4] == b"\x03\x00\x08\x00":
                try:
                    data = AXMLPrinter(data).get_xml()
                    stats["XML binario decodificado"] += 1
                except Exception:
                    stats["XML binario ilegible"] += 1
                    continue
            dest = (dest_root / Path(*p.parts)).resolve()
            if dest_root not in dest.parents:
                stats["rutas inseguras omitidas"] += 1
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            total += len(data)
            stats["extraídos"] += 1
    for k, v in stats.items():
        if k not in ("extraídos", "XML binario decodificado"):
            notes.append(f"Omitidos/advertencias: {v} × {k}.")
    return dict(stats)


def _has_output(d):
    return any(p.is_file() for p in d.rglob("*"))


def _run_jadx(exe, apk_path, source_dir, out_dir, cancel):
    """JADX con cancelación y timeout. Devuelve (ok, mensaje)."""
    log_path = out_dir / "jadx.log"
    with open(log_path, "wb") as logf:
        proc = subprocess.Popen([str(exe), "-d", str(source_dir), str(apk_path)], stdout=logf, stderr=subprocess.STDOUT)
        start = time.time()
        while proc.poll() is None:
            if cancel is not None and cancel.is_set():
                proc.kill()
                raise Cancelled()
            if time.time() - start > JADX_TIMEOUT:
                proc.kill()
                return False, f"JADX superó el tiempo máximo ({JADX_TIMEOUT // 60} min)."
            time.sleep(1)
    tail = log_path.read_text(errors="ignore")[-600:]
    if _has_output(source_dir):
        return True, ("Código descompilado con JADX." if proc.returncode == 0
                      else "Código descompilado con JADX (con errores en algunas clases).")
    return False, "JADX no generó salida: " + tail


def analyze_apk(apk_path, out_dir, jadx_path, progress, cancel=None):
    def step(stage):
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        progress(stage)

    out_dir.mkdir(parents=True, exist_ok=True)
    source_dir = out_dir / "decoded"
    source_dir.mkdir(exist_ok=True)
    notes, tools = [], []
    ind, findings = Indicators(), []

    if not zipfile.is_zipfile(apk_path):
        raise RuntimeError("El archivo no es un APK válido (no se pudo abrir como ZIP).")

    # 1) Manifiesto, firma, DEX y nativas (androguard)
    info, dex_strings = None, []
    step("Interpretando manifiesto, firma y estructura del APK")
    try:
        info, dex_strings = apkinfo.inspect_apk(apk_path, step, notes)
        tools.append("androguard")
    except Exception as e:
        log.exception("androguard falló")
        notes.append(f"No se pudo interpretar el manifiesto/DEX con androguard ({type(e).__name__}: {e}). "
                     "Se continúa con el análisis de recursos de texto.")

    # 2) JADX opcional
    jadx_used = False
    jadx_message = "JADX no configurado; el análisis de código se basó en los strings de los DEX y los recursos."
    if jadx_path:
        exe = Path(jadx_path.strip().strip('"'))
        if exe.is_dir():
            exe = exe / "bin" / ("jadx.bat" if os.name == "nt" else "jadx")
        if not exe.exists():
            jadx_message = f"No se encontró JADX en «{exe}»."
        else:
            step("Descompilando código con JADX (puede tardar varios minutos)")
            try:
                jadx_used, jadx_message = _run_jadx(exe, apk_path, source_dir, out_dir, cancel)
            except OSError as e:
                jadx_message = f"No se pudo ejecutar JADX: {e}"
    if jadx_used:
        tools.append("JADX")
    else:
        step("Extrayendo recursos de texto")
        try:
            extract_text_resources(apk_path, source_dir, notes)
        except zipfile.BadZipFile:
            raise RuntimeError("El archivo no es un APK válido (ZIP dañado).")

    # 3) Escaneo
    step("Clasificando hallazgos")
    f_tree, scanned, skipped = scan_tree(source_dir, step, ind)
    findings.extend(f_tree)
    for label, strings in dex_strings:
        step(f"Analizando strings de {label}")
        if not jadx_used:  # con JADX el código ya se escaneó como texto
            scan_strings(label, strings, findings, ind)
        else:
            ind.feed("\n".join(strings), label)
    try:
        from androguard.core.apk import APK
        res = APK(str(apk_path)).get_android_resources()
        if res is not None:
            rs = [s for pk in res.get_resolved_strings().values() for loc in pk.values() for s in loc.values()][:50000]
            scan_strings("resources.arsc", [s for s in rs if isinstance(s, str)], findings, ind)
    except Exception:
        pass  # resources.arsc es opcional

    findings.sort(key=lambda f: (len(f["terms"]), f["matching_lines"]), reverse=True)
    for i, f in enumerate(findings[:MAX_FINDINGS], 1):
        f["id"] = f"F{i}"
    counts = defaultdict(int)
    for f in findings:
        counts[f["category"]] += 1

    urls = apkinfo.finalize_urls(ind.urls)
    for i, u in enumerate(urls, 1):
        u["id"] = f"U{i}"
    rules = apkinfo.evaluate_rules(info, urls, ind.secrets) if info else []
    if not info:
        notes.append("Sin datos del manifiesto: las reglas defensivas no se pudieron evaluar.")
    if not jadx_used:
        notes.append("Sin JADX no hay código Java/Kotlin legible; los hallazgos provienen de strings de DEX y recursos.")

    return {
        "apk_name": apk_path.name,
        "tools": tools,
        "jadx_used": jadx_used,
        "status_message": jadx_message,
        "app": info,
        "rules": rules,
        "urls": urls,
        "secrets_found": len(ind.secrets),
        "files_scanned": scanned,
        "files_skipped_empty_or_large": skipped,
        "finding_groups": len(findings),
        "category_counts": dict(counts),
        "findings": findings[:MAX_FINDINGS],
        "findings_truncated": len(findings) > MAX_FINDINGS,
        "notes": notes,
        "scope_note": "Los nombres y coincidencias son indicios, no prueba de cómo funciona la app. El análisis estático no demuestra por sí solo qué acepta o rechaza un servidor.",
    }
<<<<<<< HEAD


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
=======
>>>>>>> b6e8b3eff4cd6348f6cc908633bc5dedfb1056e9
