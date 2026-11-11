# =============================================================================
# SCRIPT DE GENERACIÓN AUTOMÁTICA DE CERTIFICADOS SSL PARA WAZUH
# =============================================================================

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " [WAZUH TEST] Iniciando generacion de certificados TLS... " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$certsDir = Join-Path $PSScriptRoot "config\wazuh_indexer_ssl_certs"
if (-not (Test-Path $certsDir)) {
    New-Item -ItemType Directory -Path $certsDir -Force | Out-Null
    Write-Host "Directorio creado: $certsDir" -ForegroundColor Gray
}

# Ejecutar el contenedor de generacion de certificados
Write-Host "Descargando imagen y generando certificados..." -ForegroundColor Yellow
docker compose -f generate-certs.yml run --rm generator

if ($LASTEXITCODE -eq 0) {
    Write-Host ""
    Write-Host " Certificados generados exitosamente en ./config/wazuh_indexer_ssl_certs/" -ForegroundColor Green
    Write-Host "Ya puedes arrancar el stack con:" -ForegroundColor White
    Write-Host "   docker compose up -d" -ForegroundColor Green
} else {
    Write-Host ""
    Write-Host " Hubo un problema al generar los certificados. Comprueba que Docker Desktop esta iniciado." -ForegroundColor Red
}
