# Ashlock installer for Windows.
#   irm https://ashlock.chromoworks.com/install.ps1 | iex
$ErrorActionPreference = "Stop"

$repo  = "namashworks/Ashlock"
$asset = "ashlock-windows-x86_64.zip"
$url   = "https://github.com/$repo/releases/latest/download/$asset"
$dest  = "$env:USERPROFILE\.ashlock\bin"

Write-Host "Installing Ashlock ($asset) ..."
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$tmp = Join-Path $env:TEMP "ashlock.zip"
try {
  Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing
} catch {
  Write-Host "Could not download $url"
  Write-Host "A release with prebuilt binaries may not exist yet; see https://github.com/$repo/releases"
  exit 1
}
Expand-Archive -Path $tmp -DestinationPath $dest -Force
Remove-Item $tmp -ErrorAction SilentlyContinue

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$dest*") {
  [Environment]::SetEnvironmentVariable("Path", "$userPath;$dest", "User")
  Write-Host "Added $dest to your PATH. Restart your terminal to pick it up."
}
Write-Host "Installed. Run:  ashlock --version"
