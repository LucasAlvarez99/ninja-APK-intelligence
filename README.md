# Ninja APK Intelligence

Analizador local y de solo lectura para APK Android. Interfaz web local con Flask; análisis estático con androguard (incluido) y JADX opcional; consultas a un modelo local servido por Ollama.

## Qué analiza
- **Manifiesto** (binario, interpretado): paquete, versión, SDK, permisos (sensibles resaltados), componentes y cuáles están expuestos, flags como `debuggable` o `allowBackup`.
- **Firma**: esquemas v1/v2/v3 y certificado (sujeto, huella SHA-256, vigencia).
- **Código**: todos los DEX (multidex), strings, SDKs conocidos (anuncios, analítica, pagos, motores), ofuscación estimada y bibliotecas nativas por arquitectura.
- **Recursos**: XML binario decodificado a texto, `resources.arsc`, URLs y dominios.
- **Reglas defensivas**: cada una con severidad, confianza, motivo ("por qué importa") y evidencia. Son indicios, no vulnerabilidades confirmadas. Los secretos encontrados se muestran **redactados**.
- **JADX (opcional)**: además descompila Java/Kotlin para buscar en el código fuente.

## Requisitos
- Windows 10/11, Python 3.10 o superior
- JADX (opcional) y Ollama (opcional)

## Inicio
1. Extraé el ZIP en una carpeta, por ejemplo `C:\NinjaAPKIntelligence`.
2. Hacé doble clic en `start.bat`.
3. Abrí `http://127.0.0.1:5055` en el navegador.
4. Seleccioná el APK y, si instalaste JADX, indicá la ruta completa a `jadx.bat`.

## JADX
Descargá JADX desde su repositorio oficial de GitHub: https://github.com/skylot/jadx/releases
Indicá la ruta al ejecutable `bin\jadx.bat`, no al ZIP.

## IA local con Ollama
1. Instalá Ollama desde https://ollama.com/download/windows
2. Descargá el modelo liviano: `ollama pull qwen2.5-coder:0.5b` (o `qwen2.5-coder:1.5b` si tenés más RAM).
3. Dejá Ollama ejecutándose. La app lista automáticamente los modelos instalados en un selector.

Variables de entorno opcionales (definilas antes de `start.bat` o con `set` en la terminal):

| Variable | Default | Para qué |
|---|---|---|
| `OLLAMA_MODEL` | `qwen2.5-coder:0.5b` | Modelo preseleccionado |
| `OLLAMA_HOST` | `127.0.0.1:11434` | Si Ollama corre en otro puerto/equipo |
| `OLLAMA_NUM_CTX` | `8192` | Contexto en tokens; subilo si tu RAM lo permite |
| `OLLAMA_TIMEOUT` | `2550` | Segundos de espera por respuesta |

Comandos útiles: `ollama list` (instalados), `ollama ps` (cargados en memoria), `ollama stop <modelo>` (liberar RAM), `ollama rm <modelo>`.

## Privacidad y límites
- El servidor web escucha únicamente en 127.0.0.1.
- El APK se analiza localmente; no se sube a una API externa.
- Sin JADX se analizan manifiesto, firma, strings de los DEX y recursos; no hay código Java/Kotlin legible.
- Los resultados son indicios. Una coincidencia con `gold`, `reward` o `recharge` no demuestra cómo se calcula o valida el saldo.
- El proyecto no modifica APKs, no falsifica compras, no altera saldos ni automatiza peticiones a servidores.
- Usá el analizador únicamente con APKs que tengas derecho a inspeccionar.
- No ingreses contraseñas ni tokens del juego en la herramienta.

## Límites, retención y logs
- Protección contra APKs malformados: máximo de entradas, de archivos de texto extraídos y de tamaño total; se omiten rutas inseguras y ratios de compresión sospechosos, y **todo lo omitido se informa** en "Límites y avisos". Variables: `NINJA_MAX_ENTRIES`, `NINJA_MAX_TEXT_FILES`, `NINJA_MAX_TEXT_MB`.
- `MAX_UPLOAD_MB` (2048), `MAX_JOBS` (1 análisis simultáneo; el resto queda en cola), `JADX_TIMEOUT` (900 s).
- Se puede **cancelar** un análisis. El estado sobrevive a un reinicio y la página recupera el último resultado al recargar.
- Retención: el APK subido y los archivos descompilados se borran al terminar; los informes (`reports/`) se borran a los `REPORT_RETENTION_DAYS` (30) días.
- Logs en `logs/ninja.log` (sin datos sensibles).

## Pruebas
```
pip install pytest
python -m pytest tests
```
Opcional, para el test con un APK real: `set NINJA_TEST_APK=C:\ruta\a\un.apk`.

## Solución de problemas
- `py` no se reconoce: instalá Python desde https://www.python.org/downloads/windows/ y activá "Add Python to PATH".
- JADX no inicia: verificá que la ruta termine en `jadx.bat`.
- IA no responde: ejecutá `ollama list` y comprobá que el modelo indicado esté descargado.
- El primer análisis puede tardar varios minutos según el tamaño del APK.
