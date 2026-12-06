@echo off

rem Minimal UNIX 'rm' command for Windows implemented as a batch script.
rem Written by Daniel Collins (2026), released to public domain.

setlocal enabledelayedexpansion

set arguments_done=0
set arguments_ok=1

set recursive=0
set force=0

for %%x in (%*) do (
	set y=%%~x

	if "!y!" == "--" set arguments_done=1

	if "!arguments_done!" == "0" (
		if "!y:~0,1!" == "-" (
			call :process_switches !y:~1!
		)
	)
)

if "!arguments_ok!" == "0" (
	echo "Usage: %0 [-rf] <files>"
	
	endlocal
	exit /b 1
)

set arguments_done=0

for %%x in (%*) do (
	set y=%%~x

	set is_switch=0

	if "!arguments_done!" == "0" (
		if "!y!" == "--" (
			set arguments_done=1
		)
		if "!y:~0,1!" == "-" (
			set is_switch=1
		)
	)

	if "!is_switch!" == "0" (
		set y=!y:/=\!

		if exist "!y!\" (
			if "!force!" == "1" (
				rmdir /s /q !y! 2>NUL
			) else (
				rmdir /s /q !y!

				if !errorlevel! neq 0 (
					endlocal
					exit /b 1
				)
			)
		) else (
			if "!force!" == "1" (
				del /f /q !y! 2>NUL
			) else (
				del /f /q !y!

				if !errorlevel! neq 0 (
					endlocal
					exit /b 1
				)
			)
		)
	)
)

endlocal

exit /b 0

:process_switches
setlocal

set switches=%1
set pos=0
:NextChar
	if /I "!switches:~%pos%,1!" == "r" (
		set recursive=1
	) else (
		if "!switches:~%pos%,1!" == "f" (
			set force=1
		) else (
			set arguments_ok=0
		)
	)

	set /a pos=pos+1
	if "!switches:~%pos%,1!" NEQ "" goto NextChar

endlocal && set "arguments_ok=%arguments_ok%" && set "recursive=%recursive%" && set "force=%force%"
exit /b
