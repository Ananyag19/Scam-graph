@echo off
setlocal

python -m pip install -r requirements.txt || exit /b %errorlevel%
python engine/campaigns.py || exit /b %errorlevel%
python -m streamlit run app/main.py || exit /b %errorlevel%
