# Ninja APK Intelligence

Analizador local y de solo lectura para APK Android. Interfaz web local con Flask; análisis estático mediante JADX opcional; consultas a un modelo local servido por Ollama.

## Requisitos
- Windows 10/11
- Python 3.10 o superior
- JADX (opcional, recomendado para analizar código Java/Kotlin)
- Ollama (opcional, para consultas con IA local)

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
- El modo sin JADX solo revisa recursos de texto incluidos en el APK.
- Los resultados son indicios. Una coincidencia con `gold`, `reward` o `recharge` no demuestra cómo se calcula o valida el saldo.
- El proyecto no modifica APKs, no falsifica compras, no altera saldos ni automatiza peticiones a servidores.
- Usá el analizador únicamente con APKs que tengas derecho a inspeccionar.
- No ingreses contraseñas ni tokens del juego en la herramienta.

## Solución de problemas
- `py` no se reconoce: instalá Python desde https://www.python.org/downloads/windows/ y activá "Add Python to PATH".
- JADX no inicia: verificá que la ruta termine en `jadx.bat`.
- IA no responde: ejecutá `ollama list` y comprobá que el modelo indicado esté descargado.
- El primer análisis puede tardar varios minutos según el tamaño del APK.
