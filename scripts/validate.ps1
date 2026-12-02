param([ValidateSet('Record','CI')][string]$Mode='Record')
$ErrorActionPreference='Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$env:PYTHONPATH='src'
if ($Mode -eq 'Record') {
    & build/part10/venv/Scripts/python.exe -B scripts/validate.py record
    exit $LASTEXITCODE
}
$python='build/part10/ci-venv/Scripts/python.exe'
$vswhere="${env:ProgramFiles(x86)}/Microsoft Visual Studio/Installer/vswhere.exe"
$vs=& $vswhere -latest -property installationPath
$dump=(Get-ChildItem "$vs/VC/Tools/MSVC/*/bin/Hostx64/x64/dumpbin.exe" | Select-Object -Last 1).FullName
if (!$dump) { throw 'DUMPBIN unavailable' }
$fixtures=@{}
foreach($architecture in ('Win32','x64')){
    $path="build/part10/ci-fixture-$architecture"
    & cmake -S tests/fixtures/pe -B $path -G 'Visual Studio 18 2026' -A $architecture
    if($LASTEXITCODE){exit $LASTEXITCODE}
    & cmake --build $path --config Release
    if($LASTEXITCODE){exit $LASTEXITCODE}
    $fixtures[$architecture]=(Resolve-Path "$path/Release/pe-education.exe").Path
}
& cmake -S . -B build/part04 -G 'Visual Studio 18 2026' -A x64 "-DPython3_EXECUTABLE=$($env:PART06_BASE_PYTHON)" "-DLAB_PE_DUMPBIN=$dump" "-DLAB_PE_FIXTURE_X86=$($fixtures['Win32'])" "-DLAB_PE_FIXTURE_X64=$($fixtures['x64'])"
if($LASTEXITCODE){exit $LASTEXITCODE}
& cmake --build build/part04 --config $env:LAB_CONFIGURATION
if($LASTEXITCODE){exit $LASTEXITCODE}
foreach($configuration in ('Debug','Release')){
    if($configuration -eq $env:LAB_CONFIGURATION){ continue }
    & cmake --build build/part04 --config $configuration
    if($LASTEXITCODE){exit $LASTEXITCODE}
}
foreach($configuration in ('Debug','Release')){
    $native="build/part04/native/$configuration/defensive-lab-native.exe"
    if(!(Test-Path -LiteralPath $native -PathType Leaf)){
        throw "Required $configuration native helper was not built: $native"
    }
}
& ctest --test-dir build/part04 -C $env:LAB_CONFIGURATION --output-on-failure
if($LASTEXITCODE){exit $LASTEXITCODE}
& $python -B scripts/validate.py core
exit $LASTEXITCODE
