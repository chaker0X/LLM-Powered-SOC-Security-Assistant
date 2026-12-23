@echo off
rem Windows equivalent of the Makefile. Usage: soc.cmd setup | build | test | check-groq | app
setlocal
cd /d "%~dp0"
set PY=.venv\Scripts\python.exe
if "%1"=="setup" goto setup
if not exist %PY% (echo Run "soc.cmd setup" first.& exit /b 1)
if "%1"=="build" goto build
if "%1"=="test" (%PY% -m pytest -q & goto end)
if "%1"=="check-groq" (%PY% scripts\smoke_llm.py --provider groq --live & goto end)
if "%1"=="app" (echo Open http://localhost:8501 & %PY% -m streamlit run app\streamlit_app.py & goto end)
echo Usage: soc.cmd setup ^| build ^| test ^| check-groq ^| app
exit /b 1

:setup
if not exist %PY% python -m venv .venv || exit /b 1
%PY% -m pip install torch==2.15.0 --index-url https://download.pytorch.org/whl/cpu || exit /b 1
%PY% -m pip install -r requirements.txt -e . || exit /b 1
if not exist .env copy .env.example .env >nul
echo Add your Groq key to .env, then run "soc.cmd build".
goto end

:build
rem Finished steps are skipped, so an interrupted build can be started again.
if not exist data\processed\chunks.jsonl (%PY% -m soc_assistant.ingest.sources && %PY% -m soc_assistant.ingest.build || exit /b 1)
if not exist data\processed\chroma\chroma.sqlite3 (%PY% -m soc_assistant.retrieval.index || exit /b 1)
if exist training\artifacts\injection_minilm\model.safetensors goto end
%PY% training\download_injection_data.py || exit /b 1
%PY% training\build_injection_dataset.py || exit /b 1
%PY% training\train_injection_transformer.py || exit /b 1

:end
exit /b %errorlevel%
