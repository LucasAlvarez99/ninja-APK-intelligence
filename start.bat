@echo off
cd /d "%~dp0"
if not exist .venv (
  py -3 -m venv .venv
)
call .venv\Scripts\activate
pip install -q -r requirements.txt
rem Podes cambiar el modelo antes de iniciar:  set OLLAMA_MODEL=qwen2.5-coder:3b
if not defined OLLAMA_MODEL set OLLAMA_MODEL=qwen2.5-coder:1.5b
python app.py
pause
