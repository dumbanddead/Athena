$env:DEMO_MODE = "1"
$env:ATHENA_HOST  = "127.0.0.1"
$env:ATHENA_PORT  = "5050"
if (-not (Test-Path "frontend\dist\index.html")) {
  Push-Location frontend
  npm install
  npm run build
  Pop-Location
}
python dashboard.py
