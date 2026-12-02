param(
    [Parameter(Mandatory)][string]$BasePython,
    [Parameter(Mandatory)][string[]]$WheelCache,
    [string]$CMake = 'cmake',
    [ValidatePattern('^[a-z0-9-]{1,40}$')][string]$Name = ('demo-' + [guid]::NewGuid().ToString('N').Substring(0,12))
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$stage = Join-Path (Get-Location) "build/part11/$Name"
if (Test-Path -LiteralPath $stage) { throw 'Choose a fresh staging name' }
$source = "$stage/source"
$null = New-Item -ItemType Directory -Path $source,"$stage/dist","$stage/outside"
Copy-Item -LiteralPath CMakeLists.txt,pyproject.toml,README.md -Destination $source
foreach ($name in 'src','native','schemas','rules','requirements') {
    & robocopy $name "$source/$name" /E /XJ /XD __pycache__ /XF *.pyc /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { exit $LASTEXITCODE }
}
Remove-Item Env:PYTHONPATH,Env:PYTHONHOME -ErrorAction SilentlyContinue
& $CMake -S $source -B "$stage/native" -G 'Visual Studio 18 2026' -A x64 -DBUILD_TESTING=OFF
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& $CMake --build "$stage/native" --config Release
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& $BasePython -m venv "$stage/runtime"
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$python = "$stage/runtime/Scripts/python.exe"
$cache = @()
foreach ($folder in $WheelCache) { $cache += '--find-links',(Resolve-Path -LiteralPath $folder).Path }
& $python -m pip --disable-pip-version-check install --no-index @cache --require-hashes -r requirements/part06-windows-py312.lock -r requirements/part10-validation-windows-py312.lock
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& $python -m build --wheel --no-isolation --outdir "$stage/dist" $source
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$wheel = (Get-ChildItem -LiteralPath "$stage/dist" -Filter '*.whl' -File).FullName
& $python -m pip --disable-pip-version-check install --no-index --no-deps $wheel
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& $python -m pip --disable-pip-version-check check
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$helper = "$stage/runtime/libexec/defensive-lab"
$null = New-Item -ItemType Directory -Path $helper
Copy-Item -LiteralPath "$stage/native/native/Release/defensive-lab-native.exe" -Destination $helper
& $python -I -B scripts/demo.py --cli "$stage/runtime/Scripts/defensive-lab.exe" --outside "$stage/outside" --evidence "$stage/evidence"
exit $LASTEXITCODE

