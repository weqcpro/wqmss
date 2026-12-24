@echo off
set WQMSS_HOST=127.0.0.1
set WQMSS_PORT=8080
start "" "http://127.0.0.1:8080"
py -3 "%~dp0server.py"
