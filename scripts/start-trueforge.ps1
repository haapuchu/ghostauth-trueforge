$ErrorActionPreference = "Stop"

# Allow TrueForge's outbound SSRF guard to connect to our local MCP servers on 127.0.0.1 / localhost
if (-not $env:OUTBOUND_URL_ALLOWED_HOSTS) {
  $env:OUTBOUND_URL_ALLOWED_HOSTS = '["localhost","127.0.0.1"]'
}

Write-Host "Starting TrueForge with OUTBOUND_URL_ALLOWED_HOSTS=$env:OUTBOUND_URL_ALLOWED_HOSTS" -ForegroundColor Cyan
npx @truefoundry/trueforge@latest
