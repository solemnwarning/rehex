Set-Variable 7ZR_URL -Option Constant -Value "https://github.com/ip7z/7zip/releases/download/26.06/7zr.exe"
Set-Variable 7ZR_SHA256 -Option Constant -Value "E80DB2DAD715A6C5ADABE292D31ED54E11F4E9B99CA349827B50573B175891BC"

Set-Variable MINGW_URL -Option Constant -Value "https://github.com/redpanda-cpp/mingw-lite/releases/download/16.2.0-r1/mingw32_686-msvcrt_win98-16.2.0-r1.7z"
Set-Variable MINGW_SHA256 -Option Constant -Value "2af8fdddb3c6455e5cf12176f926c8cbc63db528275eab8b76fc04be33832bcb"

$ErrorActionPreference = "Stop"

$rehex_root_path = (Split-Path $PSScriptRoot -Parent)

$downloads_path = "$rehex_root_path\downloads"

if (-Not (Test-Path -Path $downloads_path))
{
	New-Item -Path (Split-Path $downloads_path -Parent) -Name (Split-Path $downloads_path -Leaf) -ItemType "Directory" | Out-Null
}

$mingw_download_name = (Split-Path $MINGW_URL -Leaf)
$mingw_download_path = "$downloads_path\$mingw_download_name"
$mingw_extract_path  = "$downloads_path\" + [io.path]::GetFileNameWithoutExtension($mingw_download_name)

if (-Not (Test-Path -Path "$mingw_extract_path/OK"))
{
	$7zr_download_name = (Split-Path $7ZR_URL -Leaf)
	$7zr_download_path = "$downloads_path/$7zr_download_name"

	if (-Not (Test-Path -Path $7zr_download_path) -Or -Not ((Get-FileHash $7zr_download_path -Algorithm SHA256).Hash -eq $7ZR_SHA256))
	{
		Invoke-WebRequest $7zr_URL -OutFile $7zr_download_path

		if(-Not ((Get-FileHash $7zr_download_path -Algorithm SHA256).Hash -eq $7ZR_SHA256))
		{
			throw "Downloaded file $7zr_download_name has incorrect checksum"
		}
	}

	if (-Not (Test-Path -Path $mingw_download_path) -Or -Not ((Get-FileHash $mingw_download_path -Algorithm SHA256).Hash -eq $MINGW_SHA256))
	{
		Invoke-WebRequest $MINGW_URL -OutFile $mingw_download_path

		if(-Not ((Get-FileHash $mingw_download_path -Algorithm SHA256).Hash -eq $MINGW_SHA256))
		{
			throw "Downloaded file $mingw_download_name has incorrect checksum"
		}
	}

	& $7zr_download_path x -aoa -o"$mingw_extract_path" $mingw_download_path

	if ($LASTEXITCODE -ne 0)
	{
		throw "Error extracting MinGW package"
	}

	New-Item -Path $mingw_extract_path -Name "OK" -ItemType "File"  -Value "" | Out-Null
}

$vcpkg_clone_path = "$downloads_path/vcpkg"

if (-Not (Test-Path -Path "$vcpkg_clone_path/OK"))
{
	if (Test-Path -Path $vcpkg_clone_path)
	{
		Remove-Item -Recurse -Force $vcpkg_clone_path
	}

	& git clone "https://github.com/microsoft/vcpkg.git" $vcpkg_clone_path
	if ($LASTEXITCODE -ne 0)
	{
		throw "Error cloning vcpkg repository"
	}

	New-Item -Path $vcpkg_clone_path -Name "OK" -ItemType "File"  -Value "" | Out-Null
}

$vcpkg_exe_path = "$vcpkg_clone_path\vcpkg.exe"

if (-Not (Test-Path -Path $vcpkg_exe_path))
{
	& "$vcpkg_clone_path/bootstrap-vcpkg.bat" -disableMetrics
	if ($LASTEXITCODE -ne 0)
	{
		throw "Error installing vcpkg"
	}
}

$vcpkg_install_path = "$downloads_path\vcpkg-mingw32"
$vcpkg_deploy_path = "$rehex_root_path/msvc/vcpkg-deploy"

if (-Not (Test-Path -Path $vcpkg_install_path))
{
	New-Item -Path (Split-Path $vcpkg_install_path -Parent) -Name (Split-Path $vcpkg_install_path -Leaf) -ItemType "Directory" | Out-Null

	Copy-Item "$vcpkg_deploy_path/vcpkg.json" -Destination $vcpkg_install_path -Force

	& $vcpkg_exe_path install --overlay-triplets="$vcpkg_deploy_path/triplets" --overlay-ports="$vcpkg_deploy_path/ports" --triplet i686-msvcrt-win98 --x-manifest-root="$vcpkg_install_path"
	if ($LASTEXITCODE -ne 0)
	{
		throw "Error building/installing dependencies with vcpkg"
	}
}

$mingw_bin_path = "$mingw_extract_path\" + (Get-ChildItem $mingw_extract_path -Exclude OK).Name + "\bin"
$env:Path = "$mingw_bin_path;$rehex_root_path\tools\unix-wrappers;$env:Path"

$env:CC = "gcc"

# $env:need_compiler_flags = "0"

$env:CFLAGS = "-I$vcpkg_install_path\vcpkg_installed\i686-msvcrt-win98\include"
$env:CXXFLAGS = "-I$vcpkg_install_path\vcpkg_installed\i686-msvcrt-win98\include"
$env:LDFLAGS = "-L$vcpkg_install_path\vcpkg_installed\i686-msvcrt-win98\lib"

$env:BOTAN_PKG = "botan-3"
$env:BOTAN_CFLAGS = " "
$env:BOTAN_LIBS = "-lbotan-3"

$env:CAPSTONE_CFLAGS = " "
$env:CAPSTONE_LIBS = "-lcapstone"

$env:JANSSON_CFLAGS = " "
$env:JANSSON_LIBS = "-ljansson"

$env:LUA_CFLAGS = " "
$env:LUA_LIBS = "-llua"
$env:LUA = "$vcpkg_install_path\vcpkg_installed\i686-msvcrt-win98\tools\lua\lua.exe"

$env:WX_CXXFLAGS = " "
$env:WX_LIBS = "-l:wxmsw32u_aui.a -l:wxmsw32u_propgrid.a -l:wxmsw32u_adv.a -l:wxmsw32u_core.a -l:wxbase32u.a -ltiff -ljpeg -lpng16 -llzma -lnanosvg -lnanosvgrast -lzs -luxtheme -lwinspool -lcomctl32 -lrpcrt4 -lshlwapi -lversion -loleaut32 -loleacc -luuid"

# $mingw_make_path = "$mingw_bin_path/mingw32-make"
& $args[0] $args[1 .. ($args.count - 1)]
exit $LASTEXITCODE
