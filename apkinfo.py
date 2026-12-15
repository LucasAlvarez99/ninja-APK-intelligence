"""Inspección estática profunda de un APK: manifiesto, firma, DEX, nativas, SDKs y reglas defensivas.

Todo es de solo lectura. Los resultados son indicios explicables (con confianza y motivo),
nunca vulnerabilidades confirmadas. Los datos sensibles se redactan antes de entrar al informe.
"""
import re
import logging
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlparse

log = logging.getLogger("ninja")
NS = "{http://schemas.android.com/apk/res/android}"

DANGEROUS_PERMS = {
    "READ_CALENDAR", "WRITE_CALENDAR", "CAMERA", "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS",
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "RECORD_AUDIO",
    "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE", "READ_CALL_LOG", "WRITE_CALL_LOG",
    "SEND_SMS", "RECEIVE_SMS", "READ_SMS", "RECEIVE_MMS", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "BODY_SENSORS", "ACTIVITY_RECOGNITION", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
    "POST_NOTIFICATIONS", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "MANAGE_EXTERNAL_STORAGE",
}

# prefijo de clase (formato DEX) -> (nombre, tipo)
SDK_SIGNATURES = {
    "Lcom/google/firebase/": ("Firebase", "backend/analítica"),
    "Lcom/google/android/gms/ads/": ("Google AdMob", "publicidad"),
    "Lcom/google/android/gms/analytics/": ("Google Analytics", "analítica"),
    "Lcom/google/android/play/core/": ("Google Play Core", "plataforma"),
    "Lcom/android/billingclient/": ("Google Play Billing", "pagos"),
    "Lcom/facebook/": ("Facebook SDK", "social/analítica"),
    "Lcom/unity3d/": ("Unity", "motor de juego"),
    "Lcom/unity3d/ads/": ("Unity Ads", "publicidad"),
    "Lcom/applovin/": ("AppLovin", "publicidad"),
    "Lcom/ironsource/": ("ironSource", "publicidad"),
    "Lcom/vungle/": ("Vungle", "publicidad"),
    "Lcom/chartboost/": ("Chartboost", "publicidad"),
    "Lcom/adjust/sdk/": ("Adjust", "atribución"),
    "Lcom/appsflyer/": ("AppsFlyer", "atribución"),
    "Lcom/flurry/": ("Flurry", "analítica"),
    "Lcom/crashlytics/": ("Crashlytics", "reporte de fallos"),
    "Lio/sentry/": ("Sentry", "reporte de fallos"),
    "Lcom/squareup/okhttp": ("OkHttp", "red"),
    "Lokhttp3/": ("OkHttp", "red"),
    "Lretrofit2/": ("Retrofit", "red"),
    "Lcom/android/volley/": ("Volley", "red"),
    "Lcom/bumptech/glide/": ("Glide", "imágenes"),
    "Lcom/squareup/picasso/": ("Picasso", "imágenes"),
    "Lorg/cocos2dx/": ("Cocos2d-x", "motor de juego"),
    "Lcom/badlogic/gdx/": ("libGDX", "motor de juego"),
    "Lcom/epicgames/": ("Unreal Engine", "motor de juego"),
    "Lcom/tencent/": ("Tencent SDK", "terceros"),
    "Lcom/mbridge/": ("Mintegral", "publicidad"),
    "Lcom/onesignal/": ("OneSignal", "notificaciones"),
    "Lcom/stripe/": ("Stripe", "pagos"),
    "Lcom/paypal/": ("PayPal", "pagos"),
    "Lcom/mixpanel/": ("Mixpanel", "analítica"),
    "Lcom/amplitude/": ("Amplitude", "analítica"),
    "Lcom/kochava/": ("Kochava", "atribución"),
}
_LIB_PREFIXES = ("Landroid/", "Landroidx/", "Ljava/", "Ljavax/", "Lkotlin/", "Lkotlinx/", "Lcom/google/", "Lorg/")

SECRET_PATTERNS = [
    ("Clave de API de Google", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("Access key de AWS", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Clave privada incrustada", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Token de Slack", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("Token de GitHub", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("Credenciales dentro de una URL", re.compile(r"https?://[^/\s:@\"']+:[^/\s:@\"']+@[^\s/\"']+")),
]
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]{4,}")
_IGNORED_URL_HOSTS = ("schemas.android.com", "www.w3.org", "xmlpull.org", "www.apache.org", "ns.adobe.com",
                      "schemas.microsoft.com", "java.sun.com", "localhost", "127.0.0.1", "10.0.2.2",
                      "developer.android.com", "www.example.com", "example.com")


def redact(value):
    """Nunca guardamos el secreto completo: solo inicio, fin y largo."""
    v = str(value)
    if len(v) <= 8:
        return "***"
    return f"{v[:4]}…{v[-2:]} ({len(v)} car.)"


def find_secrets(text, source, acc, seen):
    for label, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            key = (label, m.group(0))
            if key in seen or len(acc) >= 100:
                continue
            seen.add(key)
            acc.append({"type": label, "source": source, "preview": redact(m.group(0))})


def find_urls(text, source, acc):
    """acc: dict host -> {count, schemes, sample, sources}"""
    for m in URL_RE.finditer(text):
        raw = m.group(0).rstrip(".,;)'\"")
        try:
            u = urlparse(raw)
        except ValueError:
            continue
        host = (u.hostname or "").lower()
        if not host or "." not in host or host.endswith(_IGNORED_URL_HOSTS) or host in _IGNORED_URL_HOSTS:
            continue
        e = acc.setdefault(host, {"host": host, "count": 0, "schemes": set(), "sample": "", "sources": set()})
        e["count"] += 1
        e["schemes"].add(u.scheme)
        if not e["sample"]:
            # sin querystring: puede contener tokens
            e["sample"] = f"{u.scheme}://{host}{u.path}"[:160]
        if len(e["sources"]) < 5:
            e["sources"].add(source)


def finalize_urls(acc, limit=300):
    out = []
    for e in sorted(acc.values(), key=lambda x: -x["count"])[:limit]:
        out.append({"host": e["host"], "count": e["count"], "cleartext": "http" in e["schemes"],
                    "sample": e["sample"], "sources": sorted(e["sources"])})
    return out


def _quiet_androguard():
    try:
        from loguru import logger
        logger.disable("androguard")
    except Exception:
        pass


def _normalize(name, package):
    if not name:
        return ""
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


def _components(a, package, target_sdk):
    app = a.get_android_manifest_xml().find("application")
    out = []
    if app is None:
        return out
    for tag, kind in (("activity", "activity"), ("activity-alias", "activity"), ("service", "service"),
                      ("receiver", "receiver"), ("provider", "provider")):
        for el in app.findall(tag):
            has_filter = el.find("intent-filter") is not None
            attr = el.get(NS + "exported")
            if attr is not None:
                exported = attr.lower() == "true"
            elif kind == "provider":
                exported = target_sdk < 17
            else:
                exported = has_filter
            launcher = any(
                any(act.get(NS + "name") == "android.intent.action.MAIN" for act in f.findall("action"))
                for f in el.findall("intent-filter"))
            out.append({
                "kind": kind,
                "name": _normalize(el.get(NS + "name"), package),
                "exported": exported,
                "launcher": launcher,
                "permission": el.get(NS + "permission"),
                "has_intent_filter": has_filter,
            })
    return out


def _signing(a):
    info = {"v1": False, "v2": False, "v3": False, "certificates": []}
    for key, fn in (("v1", "is_signed_v1"), ("v2", "is_signed_v2"), ("v3", "is_signed_v3")):
        try:
            info[key] = bool(getattr(a, fn)())
        except Exception:
            pass
    try:
        for c in a.get_certificates():
            entry = {}
            try:
                entry["subject"] = c.subject.human_friendly
                entry["issuer"] = c.issuer.human_friendly
                entry["sha256"] = c.sha256_fingerprint.replace(" ", "")
                validity = c["tbs_certificate"]["validity"]
                entry["not_before"] = str(validity["not_before"].native)[:10]
                entry["not_after"] = str(validity["not_after"].native)[:10]
            except Exception as e:
                entry["error"] = str(e)
            info["certificates"].append(entry)
    except Exception as e:
        info["error"] = str(e)
    return info


def inspect_apk(apk_path, progress, notes):
    """Devuelve (info, dex_strings) donde dex_strings = [(nombre_dex, [strings])]. Falla sin romper el análisis."""
    _quiet_androguard()
    from androguard.core.apk import APK
    from androguard.core.dex import DEX

    progress("Interpretando manifiesto, firma y estructura del APK")
    a = APK(str(apk_path))
    package = a.get_package() or ""
    try:
        target = int(a.get_target_sdk_version() or 0)
    except (TypeError, ValueError):
        target = 0
    try:
        min_sdk = int(a.get_min_sdk_version() or 0)
    except (TypeError, ValueError):
        min_sdk = 0

    perms = []
    for p in sorted(set(a.get_permissions())):
        short = p.rsplit(".", 1)[-1]
        perms.append({"name": p, "dangerous": short in DANGEROUS_PERMS})

    manifest_app = a.get_android_manifest_xml().find("application")
    flags = {}
    if manifest_app is not None:
        for k in ("debuggable", "allowBackup", "usesCleartextTraffic", "networkSecurityConfig", "testOnly"):
            flags[k] = manifest_app.get(NS + k)

    files = a.get_files()
    native = defaultdict(list)
    for f in files:
        m = re.match(r"lib/([^/]+)/([^/]+\.so)$", f)
        if m:
            native[m.group(1)].append(m.group(2))
    dex_files = sorted(f for f in files if re.fullmatch(r"classes\d*\.dex", f))

    dex_strings, sdks, class_count, short_names, app_classes = [], {}, 0, 0, 0
    for i, raw in enumerate(a.get_all_dex()):
        label = dex_files[i] if i < len(dex_files) else f"classes{i + 1}.dex"
        progress(f"Leyendo {label} ({i + 1}/{max(len(dex_files), 1)})")
        try:
            d = DEX(raw)
            dex_strings.append((label, d.get_strings()))
            for cname in d.get_classes_names():
                class_count += 1
                for prefix, (name, kind) in SDK_SIGNATURES.items():
                    if cname.startswith(prefix):
                        sdks[name] = kind
                if not cname.startswith(_LIB_PREFIXES):
                    app_classes += 1
                    simple = cname.rstrip(";").rsplit("/", 1)[-1].split("$")[0]
                    if len(simple) <= 2:
                        short_names += 1
        except Exception as e:
            notes.append(f"No se pudo leer {label}: {e}")
    obf = round(short_names / app_classes, 2) if app_classes else 0.0

    info = {
        "package": package,
        "version_name": a.get_androidversion_name(),
        "version_code": a.get_androidversion_code(),
        "min_sdk": min_sdk, "target_sdk": target,
        "permissions": perms,
        "components": _components(a, package, target),
        "flags": flags,
        "signing": _signing(a),
        "native_libs": {abi: sorted(libs) for abi, libs in sorted(native.items())},
        "dex_files": len(dex_files), "class_count": class_count,
        "sdks": [{"name": n, "type": t} for n, t in sorted(sdks.items())],
        "obfuscation_ratio": obf,
    }
    return info, dex_strings


# ───────────── reglas defensivas ─────────────

def _rule(rid, title, severity, confidence, detail, why, evidence=None):
    return {"rule": rid, "title": title, "severity": severity, "confidence": confidence,
            "detail": detail, "why": why, "evidence": (evidence or [])[:12]}


def evaluate_rules(info, urls, secrets):
    r = []
    flags = info.get("flags", {})
    if str(flags.get("debuggable")).lower() == "true":
        r.append(_rule("MANIFEST_DEBUGGABLE", "La app es depurable", "alta", "alta",
                       "android:debuggable=\"true\" en el manifiesto.",
                       "Permite adjuntar un depurador y leer memoria o datos privados de la app en un dispositivo.",
                       ["application@debuggable=true"]))
    if str(flags.get("testOnly")).lower() == "true":
        r.append(_rule("MANIFEST_TESTONLY", "Marcada como testOnly", "baja", "alta",
                       "android:testOnly=\"true\".", "Es una compilación de prueba; no se instala normalmente."))
    if flags.get("allowBackup") is None or str(flags["allowBackup"]).lower() == "true":
        r.append(_rule("MANIFEST_ALLOW_BACKUP", "Copia de seguridad habilitada", "media", "media",
                       "allowBackup está activo (o no definido, y por defecto es verdadero).",
                       "Con adb backup, datos locales de la app pueden extraerse si el dispositivo está desbloqueado.",
                       [f"application@allowBackup={flags.get('allowBackup')}"]))
    if str(flags.get("usesCleartextTraffic")).lower() == "true":
        r.append(_rule("CLEARTEXT_ALLOWED", "Tráfico HTTP sin cifrar permitido", "media", "alta",
                       "usesCleartextTraffic=\"true\".", "Las comunicaciones pueden viajar sin cifrar y ser leídas o alteradas en la red."))
    exported = [c for c in info.get("components", []) if c["exported"] and not c["launcher"] and not c["permission"]]
    if exported:
        r.append(_rule("EXPORTED_COMPONENTS", f"{len(exported)} componentes expuestos sin permiso", "media", "media",
                       "Componentes accesibles por otras apps y sin permiso que los proteja.",
                       "Si no validan quién los invoca, otras apps podrían activarlos. Es un indicio: hay que revisar su código.",
                       [f"{c['kind']}: {c['name']}" for c in exported]))
    sig = info.get("signing", {})
    if sig.get("v1") and not (sig.get("v2") or sig.get("v3")) and info.get("min_sdk", 99) < 24:
        r.append(_rule("SIGNED_V1_ONLY", "Solo firma v1 con minSdk < 24", "baja", "media",
                       "Firmado únicamente con esquema JAR (v1).",
                       "En Android antiguos el esquema v1 no protege todo el contenido del APK (clase de problemas tipo Janus)."))
    if not (sig.get("v1") or sig.get("v2") or sig.get("v3")):
        r.append(_rule("UNSIGNED", "APK sin firma detectada", "media", "alta",
                       "No se encontró firma v1, v2 ni v3.", "Un APK sin firma no se puede instalar de forma normal ni verificar su origen."))
    for c in sig.get("certificates", []):
        if "android debug" in str(c.get("subject", "")).lower():
            r.append(_rule("DEBUG_CERTIFICATE", "Firmado con certificado de depuración", "media", "alta",
                           "El certificado es el de depuración de Android.",
                           "No identifica a un desarrollador real; es típico de compilaciones de prueba.", [c.get("sha256", "")]))
    if 0 < info.get("target_sdk", 0) < 28:
        r.append(_rule("OLD_TARGET_SDK", f"targetSdk bajo ({info['target_sdk']})", "baja", "alta",
                       "La app apunta a una versión antigua de Android.",
                       "Se ejecuta sin varias restricciones modernas de seguridad y privacidad."))
    clear = [u for u in urls if u["cleartext"]]
    if clear:
        r.append(_rule("HTTP_URLS", f"{len(clear)} dominios referenciados por HTTP", "baja", "media",
                       "Hay URLs http:// incrustadas en el código o recursos.",
                       "No significa que se usen en producción, pero conviene verificar que el tráfico real use HTTPS.",
                       [f"{u['host']} ({u['count']})" for u in clear]))
    if secrets:
        r.append(_rule("HARDCODED_SECRETS", f"{len(secrets)} posibles secretos incrustados", "alta", "media",
                       "Cadenas con formato de claves o credenciales. Se muestran redactadas.",
                       "Un secreto dentro del APK puede ser extraído por cualquiera que descargue la app.",
                       [f"{s['type']} en {s['source']}: {s['preview']}" for s in secrets]))
    dangerous = [p["name"] for p in info.get("permissions", []) if p["dangerous"]]
    if dangerous:
        r.append(_rule("DANGEROUS_PERMISSIONS", f"{len(dangerous)} permisos sensibles solicitados", "info", "alta",
                       "Permisos que Android considera de riesgo para la privacidad.",
                       "Conviene comprobar que cada uno tenga una razón en la app.", dangerous))
    if info.get("obfuscation_ratio", 0) >= 0.4:
        r.append(_rule("OBFUSCATED", "Código probablemente ofuscado", "info", "media",
                       f"{int(info['obfuscation_ratio'] * 100)}% de las clases propias tienen nombres de 1-2 letras.",
                       "Los nombres de clases y métodos no serán descriptivos; el análisis por texto será menos preciso."))
    if info.get("native_libs"):
        total = sum(len(v) for v in info["native_libs"].values())
        r.append(_rule("NATIVE_CODE", f"Contiene {total} bibliotecas nativas", "info", "alta",
                       "Hay código compilado (.so) que JADX no descompila.",
                       "Parte de la lógica puede estar fuera del análisis Java/Kotlin.",
                       [f"{abi}: {', '.join(libs[:6])}" for abi, libs in info["native_libs"].items()]))
    order = {"alta": 0, "media": 1, "baja": 2, "info": 3}
    r.sort(key=lambda x: order[x["severity"]])
    for i, rule in enumerate(r, 1):
        rule["id"] = f"R{i}"
    return r
