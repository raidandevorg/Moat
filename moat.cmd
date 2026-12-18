@echo off
rem Category: launcher (Windows).
rem Purpose: `moat scan MODEL` and every other llmguard subcommand, without installing anything.
rem Where it fits: runs `python -m llmguard` from this folder; `moat` is the shell twin.
rem Main entry points: moat SUBCOMMAND [ARGS]; the exit code is llmguard's own.
rem Reads/writes: sets PYTHONPATH for the child process only.
rem Rules: keep the caller's current folder, so relative paths work.
rem Tests: none automated; run by hand.
rem Gotchas: needs python on PATH. In PowerShell, type .\moat from this folder.
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
python -m llmguard %*
exit /b %ERRORLEVEL%
