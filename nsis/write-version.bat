@echo off

call %~dp0\..\msvc\version.bat
if %errorlevel% neq 0 exit /b %errorlevel%

rem Convert comma-delimeted version number to dot-delimeted
set PRODUCT_VERSION=%VERSION_WORDS:,=.%

echo ^!define PRODUCT_VERSION %PRODUCT_VERSION% > %~dp0\build\version.nsh

if not "%VERSION%" == "" (
	echo ^!define DIST_VERSION "%VERSION%" >> %~dp0\build\version.nsh
	echo ^!define VERSION_DESCRIPTION "Version %VERSION%" >> %~dp0\build\version.nsh
) else (
	if not "%GIT_COMMIT_SHA%" == "" (
		echo ^!define DIST_VERSION "%GIT_COMMIT_SHA%" >> %~dp0\build\version.nsh
		echo ^!define VERSION_DESCRIPTION "Snapshot %GIT_COMMIT_SHA%" >> %~dp0\build\version.nsh
	) else (
		echo Cannot determine version information
		exit /b 1
	)
)

exit /b %errorlevel%
