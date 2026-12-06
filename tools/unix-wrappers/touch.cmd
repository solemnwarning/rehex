@echo off

rem Minimal UNIX 'touch' command for Windows implemented as a batch script.
rem Written by Daniel Collins (2026), released to public domain.

setlocal enabledelayedexpansion

set arguments_done=0
set arguments_ok=1

set create=1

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
	echo "Usage: %0 [-c] <files>"
	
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

		if exist "!y!" (
			rem Updates the modified timestamp of %2 only if it exists.
			copy /B !y!+,, > NUL

			if !errorlevel! neq 0 (
				endlocal
				exit /b 1
			)
		) else (
			if "!create!" == "1" (
				call :nop > !y!
			)

			if !errorlevel! neq 0 (
				endlocal
				exit /b 1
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
	if /I "!switches:~%pos%,1!" == "c" (
		set create=0
	) else (
		set arguments_ok=0
	)

	set /a pos=pos+1
	if "!switches:~%pos%,1!" NEQ "" goto NextChar

endlocal && set "arguments_ok=%arguments_ok%" && set "create=%create%"
exit /b

:nop
exit /b
