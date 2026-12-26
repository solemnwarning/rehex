@echo off

rem Batch file used to get the version information during a build.
rem After returning, ONE OF the following variables MAY be set:
rem
rem VERSION         - Tagged release version being built, in x.x.x format.
rem GIT_COMMIT_SHA  - Git commit hash being built.
rem
rem The following variables will always be set on success:
rem
rem VERSION_WORDS   - Version number encoded for a version record.

if exist %~dp0\..\VERSION.bat (
	rem There is a VERSION.bat, we are part of a dist tarball.
	
	call %~dp0\..\VERSION.bat
	if %errorlevel% neq 0 exit /b %errorlevel%
) else (
	rem Check for .git so we can fall back to "Unknown version" if it doesn't.
	
	if exist %~dp0\..\.git\ (
		pushd %~dp0
		cd ..
		
		for /f "delims=" %%i in ('git log -1 "--format=%%H"') do set GIT_COMMIT_SHA=%%i
		if %errorlevel% neq 0 exit /b %errorlevel%
		
		popd
	)
)

if NOT "%VERSION%"=="" (
	rem This is a tagged release.
	rem Set VERSION_WORDS to VERSION with the dots substituted for commas and an extra ,0 on the end.
	set VERSION_WORDS=%VERSION:.=,%,0
) else (
	rem This is a Git snapshot (probably).
	set VERSION_WORDS=0,0,0,0
)

exit /b 0
