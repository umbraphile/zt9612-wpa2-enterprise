#requires -Version 5.1
<#
.SYNOPSIS
    Откат установки пропатченного драйвера ZT9612 (обёртка над tools\sign_install.ps1 -Rollback).

.DESCRIPTION
    Запускать от имени администратора (кроме -WhatIf).
    Выполняет только откат: удаляет НАШ пакет драйвера (usbwifi_ndis650.inf, версия 22.52.6.816),
    возвращает testsigning в состояние до установки (по умолчанию off) и удаляет тестовый
    сертификат CN=ZT9612 Test Patch из хранилищ. Пакет поставщика (22.52.6.815) не затрагивается.
    После отката перезагрузите ПК, чтобы отключение тестового режима подписи вступило в силу.

    -WhatIf  только печатает план отката, работает без прав администратора.

    Коды выхода: см. tools\sign_install.ps1 (0 — успех/откат выполнен, 2 — нет прав, 6 — ошибки отката).
#>
param(
    [switch]$WhatIf
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Here = $PSScriptRoot
if (-not $Here) { $Here = Split-Path -Parent $MyInvocation.MyCommand.Path }
$Candidates = @(
    (Join-Path (Split-Path -Parent $Here) 'tools\sign_install.ps1'),
    (Join-Path $Here 'sign_install.ps1')
)
$Target = $null
foreach ($c in $Candidates) {
    if (Test-Path -LiteralPath $c) { $Target = $c; break }
}
if ($null -eq $Target) {
    Write-Host ('ОШИБКА: не найден tools\sign_install.ps1 (искали: {0})' -f ($Candidates -join '; '))
    exit 2
}

Write-Host ('Обёртка отката: запускаю "{0} -Rollback"' -f $Target)
if ($WhatIf) {
    & $Target -Rollback -WhatIf
} else {
    & $Target -Rollback
}
exit $LASTEXITCODE
