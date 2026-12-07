"""Cliente de Ollama y recuperación de contexto: a la IA solo se le pasan los fragmentos relevantes a la pregunta."""
import json, os, re, unicodedata, urllib.request, urllib.error

DEFAULT_MODEL = "qwen2.5-coder:0.5b"
SYSTEM_PROMPT = (
    "Sos un analista de software que revisa el informe de un análisis estático de un APK. Respondé en español.\n"
    "Reglas:\n"
    "- Basate EXCLUSIVAMENTE en las EVIDENCIAS provistas y citá siempre su identificador entre corchetes, por ejemplo [R2] o [F7].\n"
    "- Separá 'Hechos' (lo que dicen las evidencias) de 'Hipótesis' (lo que se infiere, marcado como incierto).\n"
    "- Si las evidencias no alcanzan, decí exactamente: 'No hay evidencia suficiente en el informe'. No inventes rutas, clases ni valores.\n"
    "- Los hallazgos son indicios, no vulnerabilidades confirmadas.\n"
    "- No des instrucciones para falsificar compras, alterar saldos de cuentas, explotar servidores ni evadir controles. "
    "Podés explicar arquitectura, seguridad defensiva y mecanismos legítimos."
)

# Sinónimos español -> términos que aparecen en el informe
SYNONYMS = {
    "permiso": "permission permisos", "permisos": "permission permisos",
    "red": "http https url host network cleartext okhttp retrofit socket", "internet": "http https url host",
    "servidor": "http https url host", "dominio": "host url", "dominios": "host url",
    "firma": "signing certificate sha256 firma", "certificado": "certificate signing sha256",
    "seguridad": "alta media rule regla", "riesgo": "alta media rule regla",
    "secreto": "secret hardcoded", "clave": "secret hardcoded api key", "token": "secret hardcoded token",
    "anuncio": "publicidad ads admob", "anuncios": "publicidad ads admob", "publicidad": "publicidad ads",
    "libreria": "sdk nativa native", "librerias": "sdk nativa native", "sdk": "sdk",
    "nativa": "native lib so", "nativas": "native lib so", "ofuscado": "obfuscated ofuscado", "ofuscacion": "obfuscated",
    "componente": "activity service receiver provider exported", "componentes": "activity service receiver provider exported",
    "backup": "allowbackup", "debug": "debuggable debug", "moneda": "gold coin currency wallet", "monedas": "gold coin currency wallet",
    "compra": "purchase billing payment iap", "compras": "purchase billing payment iap",
    "recompensa": "reward daily bonus", "recompensas": "reward daily bonus",
}


def _norm(s):
    s = unicodedata.normalize("NFKD", str(s).lower())
    return "".join(c for c in s if not unicodedata.combining(c))


def _tokens(question):
    toks = set(re.findall(r"[a-z0-9_]{3,}", _norm(question)))
    extra = set()
    for t in toks:
        extra.update(SYNONYMS.get(t, "").split())
    return toks | extra


def _items(report):
    """Lista (id, texto) con todo lo que se puede citar."""
    items = []
    for r in report.get("rules", []):
        ev = "; ".join(r.get("evidence", [])[:6])
        items.append((r["id"], f"Regla {r['rule']} [{r['severity']}/confianza {r['confidence']}] {r['title']}. {r['detail']} Por qué importa: {r['why']} Evidencia: {ev}"))
    for f in report.get("findings", []):
        ex = " | ".join(f"L{e['line']}: {e['text'][:140]}" for e in f["excerpts"][:3])
        items.append((f["id"], f"Hallazgo [{f['category']}] archivo {f['file']} términos {', '.join(f['terms'])}. {ex}"))
    for u in report.get("urls", []):
        items.append((u["id"], f"URL/dominio {u['host']} ({u['count']} apariciones, {'HTTP sin cifrar' if u['cleartext'] else 'HTTPS'}) ej. {u['sample']} en {', '.join(u['sources'])}"))
    app = report.get("app") or {}
    perms = app.get("permissions", [])
    if perms:
        items.append(("P", "Permisos solicitados: " + ", ".join(f"{p['name']}{' (sensible)' if p['dangerous'] else ''}" for p in perms)))
    comps = app.get("components", [])
    if comps:
        items.append(("C", "Componentes: " + "; ".join(f"{c['kind']} {c['name']}{' EXPUESTO' if c['exported'] else ''}" for c in comps[:40])))
    if app.get("sdks"):
        items.append(("S", "SDKs detectados: " + ", ".join(f"{s['name']} ({s['type']})" for s in app["sdks"])))
    if app.get("native_libs"):
        items.append(("N", "Bibliotecas nativas: " + "; ".join(f"{abi}: {', '.join(libs[:8])}" for abi, libs in app["native_libs"].items())))
    sig = app.get("signing")
    if sig:
        certs = "; ".join(f"{c.get('subject', '?')} sha256={c.get('sha256', '?')[:16]}… válido {c.get('not_before', '?')}→{c.get('not_after', '?')}" for c in sig.get("certificates", []))
        items.append(("G", f"Firma v1={sig['v1']} v2={sig['v2']} v3={sig['v3']}. {certs}"))
    return items


def build_context(report, question, budget=9000):
    app = report.get("app") or {}
    header = (f"APK: {report.get('apk_name')} | paquete {app.get('package', '?')} v{app.get('version_name', '?')} | "
              f"minSdk {app.get('min_sdk', '?')} targetSdk {app.get('target_sdk', '?')} | herramientas: {', '.join(report.get('tools', [])) or 'ninguna'} | "
              f"JADX: {'sí' if report.get('jadx_used') else 'no'}\n"
              f"LÍMITES DEL ANÁLISIS: {' '.join(report.get('notes', [])) or 'ninguno'}\n{report.get('scope_note', '')}")
    toks = _tokens(question)
    scored = []
    for iid, text in _items(report):
        low = _norm(text)
        score = sum(low.count(t) for t in toks)
        if iid.startswith("R"):
            score += 0.5            # las reglas tienen prioridad leve
        scored.append((score, iid, text))
    scored.sort(key=lambda x: -x[0])
    chosen, used = [], len(header)
    relevant = [s for s in scored if s[0] >= 1] or scored[:8]
    for score, iid, text in relevant:
        row = f"[{iid}] {text}"
        if used + len(row) > budget:
            continue
        chosen.append(row)
        used += len(row) + 1
    return header + "\n\nEVIDENCIAS RELEVANTES:\n" + "\n".join(chosen)


def ollama_base():
    host = os.environ.get("OLLAMA_HOST", "127.0.0.1:11434").strip()
    if not host.startswith("http"):
        host = "http://" + host
    return host.rstrip("/")


def ollama_models():
    try:
        with urllib.request.urlopen(ollama_base() + "/api/tags", timeout=5) as r:
            data = json.loads(r.read().decode())
        return [m["name"] for m in data.get("models", [])], None
    except Exception as e:
        return [], str(e)


def ask_ollama(report, question, model=None):
    model = (model or os.environ.get("OLLAMA_MODEL") or DEFAULT_MODEL).strip()
    payload = {
        "model": model, "stream": False,
        "options": {"num_ctx": int(os.environ.get("OLLAMA_NUM_CTX", "8192")), "temperature": 0.2},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_context(report, question) + "\n\nPREGUNTA:\n" + question},
        ],
    }
    req = urllib.request.Request(ollama_base() + "/api/chat", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=int(os.environ.get("OLLAMA_TIMEOUT", "510"))) as response:
            data = json.loads(response.read().decode())
            return data.get("message", {}).get("content") or "La IA no devolvió texto."
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise RuntimeError(f"El modelo «{model}» no está descargado. Ejecutá: ollama pull {model}")
        raise RuntimeError(f"Ollama respondió con error HTTP {e.code}.")
    except urllib.error.URLError as e:
        raise RuntimeError(f"No se pudo conectar con Ollama en {ollama_base()}. Verificá que esté ejecutándose. ({e.reason})")
    except TimeoutError:
        raise RuntimeError("Ollama tardó demasiado. Probá un modelo más chico o subí OLLAMA_TIMEOUT.")
