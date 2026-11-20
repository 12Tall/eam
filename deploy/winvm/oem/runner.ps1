# WDGA EAM test-VM job runner (this project only).
# Runs \\host.lan\Data\jobs\<id>.ps1 once each; output -> \\host.lan\Data\results\<id>\.
$ErrorActionPreference = 'Continue'
$Share = '\\host.lan\Data'
while (-not (Test-Path $Share)) { Start-Sleep -Seconds 5 }
New-Item -ItemType Directory -Force "$Share\jobs", "$Share\results" | Out-Null
while ($true) {
  @{ state = 'ready'; host = $env:COMPUTERNAME; user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
     elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
     updated = (Get-Date).ToUniversalTime().ToString('o') } | ConvertTo-Json | Set-Content "$Share\runner.json" -Encoding utf8
  foreach ($Job in @(Get-ChildItem "$Share\jobs" -Filter '*.ps1' -ErrorAction SilentlyContinue | Sort-Object Name)) {
    $Id = $Job.BaseName
    if ($Id -notmatch '^[A-Za-z0-9_-]+$') { continue }
    $Out = "$Share\results\$Id"
    if (Test-Path "$Out\done.json") { continue }
    New-Item -ItemType Directory -Force $Out | Out-Null
    $Local = "C:\EAMTest\jobs\$Id.ps1"
    New-Item -ItemType Directory -Force (Split-Path $Local) | Out-Null
    Copy-Item $Job.FullName $Local -Force
    $Start = Get-Date
    & powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $Local -Share $Share -Out $Out *> "$Out\job.log"
    $Code = $LASTEXITCODE
    @{ exit = $Code; started = $Start.ToUniversalTime().ToString('o'); finished = (Get-Date).ToUniversalTime().ToString('o') } |
      ConvertTo-Json | Set-Content "$Out\done.json" -Encoding utf8
  }
  Start-Sleep -Seconds 3
}
