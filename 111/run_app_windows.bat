@echo off
python -m pip install -r requirements.txt
python -m playwright install chromium
python -m streamlit run app.py
pause
