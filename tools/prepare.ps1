param([string]$Go, [string]$CC)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
if(!$Go) { $Go=Join-Path $root '..\CyLink\third_party\toolchains\go\bin\go.exe'; if(!(Test-Path -LiteralPath $Go)) { $Go=(Get-Command go -ErrorAction Stop).Source } }
$Go=(Resolve-Path -LiteralPath $Go).Path
$env:GOROOT=Split-Path -Parent (Split-Path -Parent $Go)
$env:GOTOOLCHAIN='local'
$env:GOMODCACHE=Join-Path $root '.deps\gomodcache'
$env:GOPATH=Join-Path $root '.deps\gopath'
$env:GOCACHE=Join-Path $root '.deps\gocache'
& $Go -C (Join-Path $root 'bridge') mod download
if($LASTEXITCODE){throw 'dependency download failed'}
& $Go -C (Join-Path $root 'bridge') mod verify
if($LASTEXITCODE){throw 'checksum verification failed'}
& $Go -C (Join-Path $root 'bridge') mod vendor
if($LASTEXITCODE){throw 'vendoring failed'}
Write-Output 'Go modules verified against go.sum and vendored. CMake builds offline.'
