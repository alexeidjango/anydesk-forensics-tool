@echo off
rem Right-click this file and choose "Run as administrator". Collects only AnyDesk traces.
call "%~dp0run_acquire.cmd" --anydesk-only %*
