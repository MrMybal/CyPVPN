param([string]$CyDocSource=(Join-Path $PSScriptRoot '../../CyDoc'))
$ErrorActionPreference='Stop'
$source=(Resolve-Path -LiteralPath $CyDocSource).Path
$package=Get-Content -Raw (Join-Path $source 'package.json') | ConvertFrom-Json
if($package.name -ne 'cydoc' -or $package.version -ne '0.1.0'){throw 'Expected the inspected CyDoc 0.1.0 checkout/package'}
$destination=Join-Path $PSScriptRoot 'toolchain'
New-Item -ItemType Directory -Force $destination | Out-Null
foreach($name in @('tools','dist','src','web')){Copy-Item -LiteralPath (Join-Path $source $name) -Destination $destination -Recurse -Force}
foreach($name in @('package.json','LICENSE')){Copy-Item -LiteralPath (Join-Path $source $name) -Destination $destination -Force}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'reader.html') -Destination (Join-Path $destination 'web/reader.html') -Force
$modules=Join-Path $destination 'node_modules'
if(!(Test-Path -LiteralPath $modules)){New-Item -ItemType Junction -Path $modules -Target (Join-Path $source 'node_modules') | Out-Null}
Write-Output 'CyDoc generator copied into the documentation workspace; the source checkout remains unchanged.'
