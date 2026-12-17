#requires -Version 5.1
<#
.SYNOPSIS
    Подпись CAB-пакета ZT9612-WPA2E для аттестационной отправки Microsoft
    сертификатом кода подписи (EV / Authenticode) с меткой времени.

.DESCRIPTION
    Для ДЕРЖАТЕЛЯ сертификата кода подписи (EV). Скрипт:
      1. проверяет наличие CAB (по умолчанию dist-release\ZT9612-WPA2E-attestation.cab);
      2. ищет сертификат с закрытым ключом в Cert:\CurrentUser\My и Cert:\LocalMachine\My
         по -CertThumbprint или по -CertSubject;
      3. подписывает CAB: signtool sign /fd sha256 /tr <TimestampUrl> /td sha256 /v ...;
      4. проверяет подпись: signtool verify /pa /v <CAB>;
      5. печатает коды выхода обеих команд.

    Параметры:
      -Cab <путь>            путь к CAB (по умолчанию: dist-release\ZT9612-WPA2E-attestation.cab
                             относительно корня репозитория).
      -CertSubject <имя>    Subject сертификата, например "Company Name"
                             (ищется точное совпадение "CN=Company Name" или вхождение строки).
      -CertThumbprint <hex>  отпечаток сертификата (SHA-1 thumbprint), альтернатива -CertSubject.
      -TimestampUrl <url>    сервер метки времени (по умолчанию http://timestamp.digicert.com).
      -WhatIf                только напечатать команду; работает без администратора и без
                             сертификата (если сертификата нет — печатает это и выходит с кодом 0).

    Коды выхода:
      0  успех / -WhatIf (план)
      2  неверные параметры: не указан -CertSubject/-CertThumbprint, CAB не найден,
         некорректный -TimestampUrl
      4  ошибка: signtool.exe не найден, сертификат не найден, подпись или проверка
         подписи не прошли

    Рекомендуемое имя субъекта для signtool: /n "Company Name" — должно совпадать с
    организацией (O=) в сертификате; скрипт дополнительно использует /sha1 <thumbprint>
    найденного сертификата, чтобы подписать именно им.

.NOTES
    Файл скрипта: UTF-8 с BOM, совместим с Windows PowerShell 5.1 и PowerShell 7.
    См. docs/02-podpis-MS-attestation.md.
#>
param(
    [string]$Cab = '',
    [string]$CertSubject = '',
    [string]$CertThumbprint = '',
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$WhatIf
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$RepoRoot = Split-Path -Parent $ScriptDir
$DefaultCab = Join-Path $RepoRoot 'dist-release\ZT9612-WPA2E-attestation.cab'

function Write-Msg {
    param([string]$Message, [string]$Level = 'INFO')
    $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    Write-Host ('[{0}] {1,-5} {2}' -f $stamp, $Level, $Message)
}

function Find-Signtool {
    $roots = @(${env:ProgramFiles(x86)}, $env:ProgramFiles) | Where-Object { $_ }
    foreach ($r in $roots) {
        $kits = Join-Path $r 'Windows Kits\10\bin'
        if (Test-Path -LiteralPath $kits) {
            $vers = @(Get-ChildItem -LiteralPath $kits -Directory | Sort-Object Name -Descending)
            foreach ($v in $vers) {
                $p = Join-Path $v.FullName 'x64\signtool.exe'
                if (Test-Path -LiteralPath $p) { return $p }
            }
        }
    }
    $cmd = Get-Command 'signtool.exe' -ErrorAction SilentlyContinue
    if ($null -ne $cmd) { return $cmd.Source }
    return $null
}

function Find-CodeSignCert {
    param([string]$Thumbprint, [string]$Subject)
    $hits = @()
    foreach ($loc in @('CurrentUser', 'LocalMachine')) {
        try {
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', $loc)
            $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
            try {
                foreach ($c in @($store.Certificates)) {
                    if (-not $c.HasPrivateKey) { continue }
                    if ($Thumbprint) {
                        if ($c.Thumbprint.ToUpperInvariant() -eq $Thumbprint.Replace(' ', '').ToUpperInvariant()) {
                            $hits += [pscustomobject]@{ Cert = $c; Store = ('{0}\My' -f $loc) }
                        }
                    } elseif ($Subject) {
                        $s = $Subject.Trim()
                        $cn = 'CN=' + $s
                        if (($c.Subject -eq $s) -or ($c.Subject -eq $cn) -or ($c.Subject -like ('*' + $s + '*'))) {
                            $hits += [pscustomobject]@{ Cert = $c; Store = ('{0}\My' -f $loc) }
                        }
                    }
                }
            } finally { $store.Close() }
        } catch {
            Write-Msg ("Не удалось прочитать Cert:\{0}\My: {1}" -f $loc, $_.Exception.Message) 'WARN'
        }
    }
    if ($hits.Count -eq 0) { return $null }
    return ($hits | Sort-Object { $_.Cert.NotAfter } -Descending | Select-Object -First 1)
}

Write-Msg ('=' * 78)
Write-Msg ("sign_cab_ev.ps1  WhatIf={0}" -f [bool]$WhatIf)
Write-Msg ("Хост: {0} / {1}   PowerShell {2} ({3})" -f $env:COMPUTERNAME, $env:USERNAME, $PSVersionTable.PSVersion.ToString(), $PSVersionTable.PSEdition)

# ------------------------------------------------------------------ параметры
if (-not $Cab) { $Cab = $DefaultCab }
$CabPath = $Cab
if (-not [System.IO.Path]::IsPathRooted($CabPath)) {
    $rel = Join-Path $RepoRoot $CabPath
    if (Test-Path -LiteralPath $rel) { $CabPath = $rel }
}
if (-not (Test-Path -LiteralPath $CabPath)) {
    Write-Msg ("ОШИБКА: CAB не найден: {0}" -f $CabPath) 'ERROR'
    Write-Msg 'Сначала соберите пакет: python tools\build_attestation.py' 'ERROR'
    Write-Msg 'Код выхода: 2'
    exit 2
}
$CabPath = (Resolve-Path -LiteralPath $CabPath).Path

if (($TimestampUrl -notmatch '^https?://')) {
    Write-Msg ("ОШИБКА: -TimestampUrl должен начинаться с http:// или https:// (получено '{0}')" -f $TimestampUrl) 'ERROR'
    Write-Msg 'Код выхода: 2'
    exit 2
}
if ((-not $CertSubject) -and (-not $CertThumbprint)) {
    Write-Msg 'ОШИБКА: укажите сертификат: -CertSubject "Company Name" или -CertThumbprint <hex>.' 'ERROR'
    Write-Msg 'Код выхода: 2'
    exit 2
}

Write-Msg ("CAB: {0} ({1} байт)" -f $CabPath, (Get-Item -LiteralPath $CabPath).Length)
$cabHash = ''
try { $cabHash = (Get-FileHash -LiteralPath $CabPath -Algorithm SHA256).Hash.ToLower() } catch { }
if ($cabHash) { Write-Msg ("sha256(CAB до подписи): {0}" -f $cabHash) }

# ------------------------------------------------------------------ signtool
$signtool = Find-Signtool
if ($null -eq $signtool) {
    if ($WhatIf) {
        Write-Msg 'signtool.exe не найден (Windows Kits 10 не установлен) — в -WhatIf это не ошибка, команда только печатается.' 'WARN'
        $signtool = 'signtool.exe'
    } else {
        Write-Msg 'ОШИБКА: signtool.exe не найден (искали в Windows Kits\10\bin\*\x64 и в PATH). Установите Windows SDK.' 'ERROR'
        Write-Msg 'Код выхода: 4'
        exit 4
    }
} else {
    Write-Msg ("signtool: {0}" -f $signtool)
}

# ------------------------------------------------------------------ сертификат
$found = Find-CodeSignCert -Thumbprint $CertThumbprint -Subject $CertSubject
if ($null -eq $found) {
    $what = ''
    if ($CertThumbprint) { $what = ('-CertThumbprint {0}' -f $CertThumbprint) } else { $what = ('-CertSubject "{0}"' -f $CertSubject) }
    Write-Msg ("СЕРТИФИКАТ НЕ НАЙДЕН: в Cert:\CurrentUser\My и Cert:\LocalMachine\My нет сертификата с закрытым ключом по запросу {0}." -f $what) 'ERROR'
    Write-Msg 'Это ожидаемо на машине без сертификата кода подписи (EV-токен/сертификат не установлен).' 'WARN'
    Write-Msg 'Для подписи нужен держатель EV-сертификата: вставьте токен, установите сертификат в личное хранилище и повторите.' 'WARN'
    if ($CertSubject) {
        Write-Msg ("Ожидаемая команда: `"{0}`" sign /s MY /n `"{1}`" /fd sha256 /tr {2} /td sha256 /v `"{3}`"" -f $signtool, $CertSubject, $TimestampUrl, $CabPath)
    } else {
        Write-Msg ("Ожидаемая команда: `"{0}`" sign /s MY /sha1 {1} /fd sha256 /tr {2} /td sha256 /v `"{3}`"" -f $signtool, $CertThumbprint, $TimestampUrl, $CabPath)
    }
    if ($WhatIf) {
        Write-Msg 'РЕЖИМ -WhatIf: подпись не выполнялась (сертификата нет). Код выхода: 0'
        exit 0
    }
    Write-Msg 'Код выхода: 4'
    exit 4
}

$cert = $found.Cert
Write-Msg ("Сертификат найден: Subject='{0}'; Issuer='{1}'; Thumbprint={2}; NotAfter={3}; хранилище Cert:\{4}" -f $cert.Subject, $cert.Issuer, $cert.Thumbprint, $cert.NotAfter, $found.Store)
try {
    $hasCodeSigning = $false
    foreach ($ext in @($cert.Extensions)) {
        if ($ext -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
            foreach ($oid in @($ext.EnhancedKeyUsages)) {
                if ($oid.Value -eq '1.3.6.1.5.5.7.3.3') { $hasCodeSigning = $true }
            }
        }
    }
    if (-not $hasCodeSigning) { Write-Msg 'ВНИМАНИЕ: в сертификате не найден EKU Code Signing (1.3.6.1.5.5.7.3.3) — подпись может не пройти.' 'WARN' }
} catch { }

# ------------------------------------------------------------------ команда подписи
$signArgs = @('sign', '/fd', 'sha256', '/tr', $TimestampUrl, '/td', 'sha256', '/v', '/sha1', $cert.Thumbprint, $CabPath)
$signCmdText = ('"{0}" {1}' -f $signtool, ($signArgs -join ' '))
Write-Msg ("Команда подписи : {0}" -f $signCmdText)

if ($WhatIf) {
    Write-Msg ("Команда проверки: `"{0}`" verify /pa /v `"{1}`"" -f $signtool, $CabPath)
    Write-Msg 'РЕЖИМ -WhatIf: подпись и проверка не выполнялись, файл не изменён. Код выхода: 0'
    exit 0
}

# ------------------------------------------------------------------ подпись
Write-Msg '--- Подпись CAB ---'
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$signOut = @()
try {
    $signOut = @(& $signtool @signArgs 2>&1 | ForEach-Object { [string]$_ })
    $signCode = $LASTEXITCODE
} catch {
    $signOut = @($_.Exception.Message)
    $signCode = -1
} finally {
    $ErrorActionPreference = $prevEap
}
foreach ($l in $signOut) { Write-Msg ("  signtool: " + $l) }
Write-Msg ("signtool sign: код выхода {0}" -f $signCode)
if ($signCode -ne 0) {
    Write-Msg ("ОШИБКА: подпись не выполнена (код {0})." -f $signCode) 'ERROR'
    Write-Msg 'Код выхода: 4'
    exit 4
}

# ------------------------------------------------------------------ проверка
Write-Msg '--- Проверка подписи: signtool verify /pa /v ---'
$verifyArgs = @('verify', '/pa', '/v', $CabPath)
$verifyOut = @()
$ErrorActionPreference = 'Continue'
try {
    $verifyOut = @(& $signtool @verifyArgs 2>&1 | ForEach-Object { [string]$_ })
    $verifyCode = $LASTEXITCODE
} catch {
    $verifyOut = @($_.Exception.Message)
    $verifyCode = -1
} finally {
    $ErrorActionPreference = $prevEap
}
foreach ($l in $verifyOut) { Write-Msg ("  verify: " + $l) }
Write-Msg ("signtool verify: код выхода {0}" -f $verifyCode)

$newHash = ''
try { $newHash = (Get-FileHash -LiteralPath $CabPath -Algorithm SHA256).Hash.ToLower() } catch { }
if ($newHash) { Write-Msg ("sha256(CAB после подписи): {0}" -f $newHash) }

if ($verifyCode -ne 0) {
    Write-Msg ("ОШИБКА: проверка подписи CAB не прошла (код {0})." -f $verifyCode) 'ERROR'
    Write-Msg 'Код выхода: 4'
    exit 4
}
Write-Msg 'ГОТОВО: CAB подписан и проверен (signtool verify /pa /v — код 0). Код выхода: 0'
exit 0
