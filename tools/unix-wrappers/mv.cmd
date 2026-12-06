@echo off

rem Minimal UNIX 'mv' command for Windows implemented as a batch script.
rem Written by Daniel Collins (2026), released to public domain.

setlocal enabledelayedexpansion

set arguments_done=0
set arguments_ok=1

set source=
set destination=
set force=0

for %%x in (%*) do (
	set y=%%~x

	if "!y!" == "--" set arguments_done=1

	if "!arguments_done!" == "0" (
		if "!y:~0,1!" == "-" (
			call :process_switches !y:~1!
		) else (
			call :process_operand !y!
		)
	) else (
		call :process_operand !y!
	)
)

if "!destination!" == "" (
	set arguments_ok=0
)

if "!arguments_ok!" == "0" (
	echo "Usage: %0 [-f] <source> <destination>"
	
	endlocal
	exit /b 1
)

if "!force!" == "1" (
	move /y !source! !destination!

	if !errorlevel! neq 0 (
		endlocal
		exit /b 1
	)
) else (
	move !source! !destination!
	
	if !errorlevel! neq 0 (
		endlocal
		exit /b 1
	)
)

endlocal

exit /b 0

:process_switches
setlocal

set switches=%1
set pos=0
:NextChar
	if "!switches:~%pos%,1!" == "f" (
		set force=1
	) else (
		set arguments_ok=0
	)

	set /a pos=pos+1
	if "!switches:~%pos%,1!" NEQ "" goto NextChar

endlocal && set "arguments_ok=%arguments_ok%" && set "force=%force%"
exit /b

:process_operand

if "!source!" == "" (
	set source=%1
	set source=!source:/=\!
) else (
	if "!destination!" == "" (
		set destination=%1
		set destination=!destination:/=\!
	) else (
		set arguments_ok=0
	)
)

exit /b
