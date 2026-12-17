#requires -Version 5.1
<#
.SYNOPSIS
    Установка пропатченного драйвера ZT9612 (WPA2-Enterprise / 802.1X) под тестовой подписью.
    Двухэтапная: этап 1 включает тестовый режим подписи и просит перезагрузку (код 10),
    этап 2 (после перезагрузки) подписывает файлы, устанавливает драйвер и собирает отчёты (код 0).

.DESCRIPTION
    Скрипт запускается ВЛАДЕЛЬЦЕМ от имени администратора. Он:
      1. создаёт (или переиспользует) самоподписанный сертификат кода подписи
         CN=ZT9612 Test Patch (FriendlyName ZT9612-Test-Patch) в Cert:\CurrentUser\My,
         экспортирует открытую часть в dist\ZT9612-Test-Patch.cer, временный PFX — во временный
         каталог со случайным паролем и удаляет его после подписи;
      2. импортирует .cer в Cert:\LocalMachine\Root и Cert:\LocalMachine\TrustedPublisher;
      3. подписывает dist\usbwifi_ndis650.sys и dist\usbwifi_ndis650_patched.cat
         (signtool sign /fd sha256, без метки времени) и проверяет (signtool verify /pa /v);
      4. сохраняет состояние ДО установки в out\wave-c\prior_state.json и включает
         bcdedit /set testsigning on;
      5. если тестовый режим не активен в текущей загрузке — печатает «требуется перезагрузка»
         и выходит с кодом 10; после перезагрузки (повторный запуск) выполняет
         pnputil /add-driver dist\usbwifi_ndis650.inf /install;
      6. собирает отчёты: pnputil /enum-drivers, Get-PnpDevice по USB\VID_350B&PID_9612,
         netsh wlan show drivers -> out\wave-c\after_install_show_drivers.txt;
      7. печатает итог и выходит с кодом 0.

    -Rollback   удаляет ТОЛЬКО наш пакет драйвера (исходное имя usbwifi_ndis650.inf и версия
                22.52.6.816), возвращает testsigning в состояние из prior_state.json (по умолчанию off)
                и удаляет тестовый сертификат из хранилищ по отпечатку.
                Пакет поставщика (usbwifi_ndis650.inf 22.52.6.815) не затрагивается.
    -WhatIf     только печатает план; работает БЕЗ прав администратора и ничего не меняет.

    Коды выхода: 0 — успех / dry-run / откат выполнен; 2 — не выполнены предпосылки (не админ,
    нет файлов, не тот INF/SYS); 3 — включён Secure Boot; 4 — ошибка сертификата/подписи/bcdedit;
    5 — ошибка установки драйвера (pnputil); 6 — откат завершился с ошибками; 10 — этап 1/2:
    включён testsigning, требуется перезагрузка.

    Журнал: out\wave-c\sign_install.log (для -WhatIf — out\wave-c\sign_install_whatif.log).
    Файлы скрипта: UTF-8 с BOM (корректно читается и PowerShell 5.1, и PowerShell 7).
#>
param(
    [switch]$Rollback,
    [switch]$WhatIf
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------ пути и константы
$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$RootDir   = Split-Path -Parent $ScriptDir
$DistDir   = Join-Path $RootDir 'dist'
$OutDir    = Join-Path $RootDir 'out\wave-c'

$InfPath         = Join-Path $DistDir 'usbwifi_ndis650.inf'
$SysPath         = Join-Path $DistDir 'usbwifi_ndis650.sys'
$CatPath         = Join-Path $DistDir 'usbwifi_ndis650_patched.cat'
$CerPath         = Join-Path $DistDir 'ZT9612-Test-Patch.cer'
$PriorStatePath  = Join-Path $OutDir  'prior_state.json'
$ShowDriversPath = Join-Path $OutDir  'after_install_show_drivers.txt'
$EnumDriversPath = Join-Path $OutDir  'after_install_enum_drivers.txt'

$ExpectedSysSha256 = 'e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d'
$OurInfName        = 'usbwifi_ndis650.inf'
$OurDriverVer      = '22.52.6.816'
$OurInfDriverVer   = '12/17/2026,22.52.6.816'
$OurCatalogName    = 'usbwifi_ndis650_patched.cat'
$CertSubject       = 'CN=ZT9612 Test Patch'
$CertFriendlyName  = 'ZT9612-Test-Patch'
$HwidFilter        = 'USB\VID_350B&PID_9612*'

$script:LogFile = if ($WhatIf) { Join-Path $OutDir 'sign_install_whatif.log' } else { Join-Path $OutDir 'sign_install.log' }
if (-not (Test-Path -LiteralPath $OutDir)) {
    if ($WhatIf) { $script:LogFile = $null }
    else { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
}

# ------------------------------------------------------------------ вывод в консоль и журнал
function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = '[{0}] {1,-5} {2}' -f $stamp, $Level, $Message
    Write-Host $line
    if ($script:LogFile) {
        try { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 -ErrorAction Stop } catch { }
    }
}

# ------------------------------------------------------------------ вспомогательные функции
function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $code = -1
    $lines = @()
    try {
        $lines = @(& $FilePath @Arguments 2>&1 | ForEach-Object { [string]$_ })
        if ($null -ne $LASTEXITCODE) { $code = $LASTEXITCODE }
    } catch {
        $lines = @($_.Exception.Message)
    } finally {
        $ErrorActionPreference = $prevEap
    }
    return [pscustomobject]@{ ExitCode = $code; Output = @($lines) }
}

function Test-IsAdmin {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object System.Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-SecureBootInfo {
    $regPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
    foreach ($name in @('UEFISecureBootEnabled', 'UEFISecureBoot')) {
        try {
            if (Test-Path -LiteralPath $regPath) {
                $item = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
                $prop = $item.PSObject.Properties[$name]
                if ($null -ne $prop -and $null -ne $prop.Value) {
                    return [pscustomobject]@{ Present = $true; Name = $name; Value = [int]$prop.Value }
                }
            }
        } catch { }
    }
    return [pscustomobject]@{ Present = $false; Name = ''; Value = 0 }
}

function Get-CodeIntegrityOptions {
    try {
        if (-not ('Zt9612Ci.Native' -as [type])) {
            $src = @"
using System;
using System.Runtime.InteropServices;
namespace Zt9612Ci {
  public static class Native {
    [StructLayout(LayoutKind.Sequential)]
    public struct SCI { public uint Length; public uint Options; }
    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int infoClass, ref SCI info, int len, out int retLen);
    public static uint GetOptions() {
      SCI s = new SCI();
      s.Length = (uint)Marshal.SizeOf(typeof(SCI));
      int rl;
      int st = NtQuerySystemInformation(103, ref s, Marshal.SizeOf(typeof(SCI)), out rl);
      if (st != 0) { throw new Exception("NtQuerySystemInformation status 0x" + st.ToString("X8")); }
      return s.Options;
    }
  }
}
"@
            Add-Type -TypeDefinition $src -ErrorAction Stop
        }
        return [uint32][Zt9612Ci.Native]::GetOptions()
    } catch {
        Write-Log ("Не удалось определить CodeIntegrityOptions: " + $_.Exception.Message) 'WARN'
        return $null
    }
}

function Get-TestSigningActive {
    $opts = Get-CodeIntegrityOptions
    if ($null -ne $opts) {
        return [pscustomobject]@{ Active = (([uint32]$opts -band 2) -ne 0); Options = $opts; Source = 'CodeIntegrity' }
    }
    $r = Invoke-Native -FilePath 'bcdedit.exe' -Arguments @('/enum', '{current}')
    if ($r.ExitCode -eq 0) {
        foreach ($l in $r.Output) {
            if ($l -match '^\s*testsigning\s+(\S+)') {
                $v = $Matches[1].ToLower()
                if ($v -match '^(yes|1|on|да|вкл)') { return [pscustomobject]@{ Active = $true; Options = $null; Source = 'bcdedit' } }
                if ($v -match '^(no|0|off|нет|выкл)') { return [pscustomobject]@{ Active = $false; Options = $null; Source = 'bcdedit' } }
            }
        }
    }
    return [pscustomobject]@{ Active = $null; Options = $null; Source = 'none' }
}

function Get-TestsigningStored {
    $r = Invoke-Native -FilePath 'bcdedit.exe' -Arguments @('/enum', '{current}')
    $res = [pscustomobject]@{ Ok = $false; Value = $null; Raw = ($r.Output -join "`r`n") }
    if ($r.ExitCode -ne 0) { return $res }
    $res.Ok = $true
    foreach ($l in $r.Output) {
        if ($l -match '^\s*testsigning\s+(\S+)') {
            $v = $Matches[1].ToLower()
            if ($v -match '^(yes|1|on|да|вкл)') { $res.Value = $true }
            elseif ($v -match '^(no|0|off|нет|выкл)') { $res.Value = $false }
        }
    }
    return $res
}

function Get-OurCurrentUserCert {
    $found = @()
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
    try {
        $found = @($store.Certificates | Where-Object { $_.Subject -eq $CertSubject -and $_.HasPrivateKey })
    } finally { $store.Close() }
    if ($found.Count -eq 0) { return $null }
    return ($found | Sort-Object NotAfter -Descending | Select-Object -First 1)
}

function Get-StoreCertsBySubject {
    param([string]$StoreName, [string]$Location)
    $res = @()
    try {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($StoreName, $Location)
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        try {
            $res = @($store.Certificates | Where-Object { $_.Subject -eq $CertSubject })
        } finally { $store.Close() }
    } catch { }
    return $res
}

function Add-CertToMachineStore {
    param(
        [Parameter(Mandatory = $true)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
        [Parameter(Mandatory = $true)][string]$StoreName
    )
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($StoreName, 'LocalMachine')
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    try {
        $exists = @($store.Certificates | Where-Object { $_.Thumbprint -eq $Cert.Thumbprint }).Count -gt 0
        if ($exists) { return $false }
        $store.Add($Cert)
        return $true
    } finally { $store.Close() }
}

function Remove-CertByThumbprint {
    param([string]$Thumbprint, [string]$StoreName, [string]$Location)
    $removed = 0
    try {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($StoreName, $Location)
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        try {
            $hits = @($store.Certificates | Where-Object { $_.Thumbprint -eq $Thumbprint })
            foreach ($h in $hits) { $store.Remove($h); $removed++ }
        } finally { $store.Close() }
    } catch {
        Write-Log ("Не удалось удалить сертификат из {0}\{1}: {2}" -f $Location, $StoreName, $_.Exception.Message) 'WARN'
    }
    return $removed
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

function Get-OurDriverStorePackages {
    # Возвращает ТОЛЬКО пакеты, у которых исходное имя usbwifi_ndis650.inf И версия 22.52.6.816
    # (пакет поставщика 22.52.6.815 не совпадает по версии и не выбирается никогда).
    param([string[]]$EnumLines)
    $result = @()
    $blocks = @()
    $cur = New-Object System.Collections.ArrayList
    foreach ($l in $EnumLines) {
        if ([string]::IsNullOrWhiteSpace($l)) {
            if ($cur.Count -gt 0) { $blocks += ,@($cur.ToArray()); $cur.Clear() }
        } else {
            [void]$cur.Add($l)
        }
    }
    if ($cur.Count -gt 0) { $blocks += ,@($cur.ToArray()) }
    foreach ($b in $blocks) {
        $text = ($b -join "`n")
        if ($text -notmatch 'usbwifi_ndis650\.inf') { continue }
        if ($text -notmatch [regex]::Escape($OurDriverVer)) { continue }
        if ($text -match '(oem\d+\.inf)') {
            $result += [pscustomobject]@{ PublishedName = $Matches[1]; Text = $text }
        }
    }
    return $result
}

function Show-Sha256 {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower()
}

function Show-Plan {
    param($State)
    if ($State.Rollback) {
        Write-Log '==================== ПЛАН ОТКАТА (-Rollback -WhatIf). Ничего не выполняется. ===================='
    } else {
        Write-Log '==================== ПЛАН УСТАНОВКИ (-WhatIf). Ничего не выполняется. ===================='
    }
    Write-Log ("Права администратора     : {0}" -f $(if ($State.IsAdmin) { 'да' } else { 'нет (реальный запуск требует администратора)' }))
    if ($State.SecureBoot.Present) {
        Write-Log ("Secure Boot (реестр)     : {0}={1}" -f $State.SecureBoot.Name, $State.SecureBoot.Value)
    } else {
        Write-Log 'Secure Boot (реестр)     : ключ UEFISecureBootEnabled/UEFISecureBoot не найден (считаем, что Secure Boot выключен)'
    }
    if ($null -ne $State.TestSign.Options) {
        Write-Log ("testsigning сейчас       : активно={0}; источник={1}; CodeIntegrityOptions=0x{2:X}" -f $State.TestSign.Active, $State.TestSign.Source, [uint32]$State.TestSign.Options)
    } else {
        Write-Log ("testsigning сейчас       : активно={0}; источник={1}" -f $State.TestSign.Active, $State.TestSign.Source)
    }
    Write-Log ("dist\usbwifi_ndis650.sys : есть={0}; sha256={1}" -f $State.SysExists, $State.SysSha)
    Write-Log ("                           ожидается sha256={0}; подписан нашим сертификатом={1}" -f $ExpectedSysSha256, $State.SysSignedByUs)
    Write-Log ("dist\usbwifi_ndis650.inf : есть={0}; DriverVer={1}: {2}; CatalogFile={3}: {4}" -f $State.InfExists, $OurInfDriverVer, $State.InfVerOk, $OurCatalogName, $State.InfCatOk)
    Write-Log ("dist\{0}   : есть={1}" -f $OurCatalogName, $State.CatExists)
    Write-Log ("Существующий сертификат  : {0}" -f $State.CertInfo)
    Write-Log ("prior_state.json         : есть={0} ({1})" -f $State.PriorExists, $PriorStatePath)
    Write-Log ("Файлы журнала/отчётов    : {0}" -f $OutDir)

    if ($State.Rollback) {
        Write-Log 'Шаги отката:'
        Write-Log ("  1. pnputil /enum-drivers -> найти пакеты с исходным именем {0} и версией {1} (пакет поставщика 22.52.6.815 не трогается)" -f $OurInfName, $OurDriverVer)
        Write-Log '  2. для каждого найденного пакета: pnputil /delete-driver oemNNN.inf /uninstall /force'
        Write-Log '  3. bcdedit /set testsigning off (или значение testsigning_stored_bcdedit из prior_state.json, если было on)'
        Write-Log '  4. удалить сертификат CN=ZT9612 Test Patch по отпечатку из Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher, Cert:\CurrentUser\My'
        Write-Log '  5. напечатать итог, код выхода 0'
        return
    }

    Write-Log 'Шаги установки:'
    Write-Log ("  1. Проверки: администратор; Secure Boot={0} (при 1 — остановка, код 3); наличие dist\usbwifi_ndis650.sys/.inf/{1}; INF DriverVer={2}, CatalogFile={1}; sha256(sys)={3}" -f $State.SecureBoot.Value, $OurCatalogName, $OurInfDriverVer, $ExpectedSysSha256.Substring(0, 16) + '...')
    Write-Log ("  2. Сертификат кода подписи '{0}' (FriendlyName {1}, KeyUsage DigitalSignature) в Cert:\CurrentUser\My: создать, если нет, иначе переиспользовать" -f $CertSubject, $CertFriendlyName)
    Write-Log ("     экспорт открытой части -> {0}; временный PFX со случайным паролем -> %TEMP%, удаляется после подписи" -f $CerPath)
    Write-Log '  3. импорт .cer в Cert:\LocalMachine\Root и Cert:\LocalMachine\TrustedPublisher (если отпечатка ещё нет)'
    Write-Log ("  4. signtool sign /fd sha256 (без метки времени): {0}, {1}" -f $SysPath, $CatPath)
    Write-Log ("  5. signtool verify /pa /v для каталога и .sys (вывод в журнал)")
    Write-Log ("  6. сохранить состояние ДО установки в {0} (если файла ещё нет); bcdedit /set testsigning on" -f $PriorStatePath)
    Write-Log '  7. если testsigning НЕ активен в текущей загрузке -> сообщение «требуется перезагрузка», код выхода 10 (этап 1/2)'
    Write-Log ("  8. (этап 2/2, после перезагрузки) pnputil /add-driver {0} /install" -f $InfPath)
    Write-Log ("  9. отчёты: pnputil /enum-drivers -> {0}; Get-PnpDevice по {1}; netsh wlan show drivers -> {2}" -f $EnumDriversPath, $HwidFilter, $ShowDriversPath)
    Write-Log ' 10. итог, код выхода 0'
}

# ------------------------------------------------------------------ откат
function Invoke-Rollback {
    Write-Log '==================== ОТКАТ (-Rollback) ===================='
    $fail = $false
    $deleted = 0

    # 1) удалить ТОЛЬКО наш пакет драйвера
    Write-Log ("Пакеты в хранилище драйверов: ищу исходное имя {0} и версию {1} ..." -f $OurInfName, $OurDriverVer)
    $enum = Invoke-Native -FilePath 'pnputil.exe' -Arguments @('/enum-drivers')
    if ($enum.ExitCode -ne 0) {
        Write-Log ("pnputil /enum-drivers вернул код {0}" -f $enum.ExitCode) 'WARN'
    }
    $pkgs = @(Get-OurDriverStorePackages -EnumLines $enum.Output)
    if ($pkgs.Count -eq 0) {
        Write-Log ("Наш пакет ({0} {1}) в хранилище драйверов не найден — удалять нечего." -f $OurInfName, $OurDriverVer)
    }
    foreach ($p in $pkgs) {
        $pub = $p.PublishedName
        if ($pub -notmatch '^oem\d+\.inf$') {
            Write-Log ("Пропуск: недопустимое опубликованное имя '{0}'" -f $pub) 'WARN'
            continue
        }
        Write-Log ("pnputil /delete-driver {0} /uninstall /force   (наш пакет {1} {2})" -f $pub, $OurInfName, $OurDriverVer)
        $r = Invoke-Native -FilePath 'pnputil.exe' -Arguments @('/delete-driver', $pub, '/uninstall', '/force')
        foreach ($l in $r.Output) { Write-Log ("  pnputil: " + $l) }
        if ($r.ExitCode -ne 0) {
            Write-Log ("pnputil /delete-driver {0} вернул код {1}" -f $pub, $r.ExitCode) 'ERROR'
            $fail = $true
        } else {
            Write-Log ("Пакет {0} удалён." -f $pub)
            $deleted++
        }
    }

    # 2) вернуть testsigning в состояние ДО установки
    $restoreOn = $false
    if (Test-Path -LiteralPath $PriorStatePath) {
        try {
            $prior = Get-Content -LiteralPath $PriorStatePath -Raw -Encoding UTF8 | ConvertFrom-Json
            $prop = $prior.PSObject.Properties['testsigning_stored_bcdedit']
            if ($null -ne $prop) {
                Write-Log ("prior_state.json: сохранённое значение testsigning = {0}" -f $prop.Value)
                if ($prop.Value -eq $true) { $restoreOn = $true }
            }
        } catch {
            Write-Log ("Не удалось прочитать {0}: {1}" -f $PriorStatePath, $_.Exception.Message) 'WARN'
        }
    } else {
        Write-Log 'prior_state.json не найден — возвращаю testsigning=off (как по умолчанию).'
    }
    $tsVal = if ($restoreOn) { 'on' } else { 'off' }
    $r = Invoke-Native -FilePath 'bcdedit.exe' -Arguments @('/set', 'testsigning', $tsVal)
    foreach ($l in $r.Output) { Write-Log ("  bcdedit: " + $l) }
    if ($r.ExitCode -ne 0) {
        Write-Log ("bcdedit /set testsigning {0} вернул код {1}" -f $tsVal, $r.ExitCode) 'ERROR'
        $fail = $true
    } else {
        Write-Log ("testsigning установлен в '{0}' (как было до установки); изменение вступит в силу после перезагрузки." -f $tsVal)
    }

    # 3) удалить тестовый сертификат по отпечатку из хранилищ
    $thumbs = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $CerPath) {
        try {
            $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CerPath)
            if ($c.Subject -eq $CertSubject) {
                if (-not $thumbs.Contains($c.Thumbprint)) { $thumbs.Add($c.Thumbprint) }
            }
        } catch {
            Write-Log ("Не удалось прочитать {0}: {1}" -f $CerPath, $_.Exception.Message) 'WARN'
        }
    }
    foreach ($loc in @('LocalMachine', 'CurrentUser')) {
        foreach ($sn in @('Root', 'TrustedPublisher', 'My')) {
            foreach ($c in @(Get-StoreCertsBySubject -StoreName $sn -Location $loc)) {
                if (-not $thumbs.Contains($c.Thumbprint)) { $thumbs.Add($c.Thumbprint) }
            }
        }
    }
    if ($thumbs.Count -eq 0) {
        Write-Log 'Тестовый сертификат CN=ZT9612 Test Patch не найден ни в одном хранилище.'
    } else {
        foreach ($t in $thumbs) {
            $n = 0
            foreach ($loc in @('LocalMachine', 'CurrentUser')) {
                foreach ($sn in @('Root', 'TrustedPublisher', 'My')) {
                    $k = Remove-CertByThumbprint -Thumbprint $t -StoreName $sn -Location $loc
                    $n += $k
                    if ($k -gt 0) { Write-Log ("Удалён сертификат {0} из Cert:\{1}\{2}" -f $t, $loc, $sn) }
                }
            }
            if ($n -eq 0) { Write-Log ("Сертификат {0} в хранилищах не найден (уже удалён)." -f $t) }
        }
    }

    Write-Log '-------------------- ИТОГ ОТКАТА --------------------'
    Write-Log ("Удалено наших пакетов драйвера : {0}" -f $deleted)
    Write-Log ("testsigning                    : '{0}'" -f $tsVal)
    Write-Log ("Тестовый сертификат            : удалён из LocalMachine\Root, LocalMachine\TrustedPublisher, CurrentUser\My (по отпечатку)")
    Write-Log ("Пакет поставщика (22.52.6.815) : не затрагивался" )
    if ($fail) {
        Write-Log 'ОТКАТ ЗАВЕРШЁН С ОШИБКАМИ (см. строки ERROR выше). Код выхода: 6'
        return 6
    }
    Write-Log 'ОТКАТ ВЫПОЛНЕН. Перезагрузите ПК, чтобы отключение тестового режима подписи вступило в силу. Код выхода: 0'
    return 0
}

# ------------------------------------------------------------------ служебный тестовый хук
# ZT9612_FUNCTIONS_ONLY=1: только определить функции и выйти (ничего не выполнять).
# Используется в out\wave-c\VERIFY.md для юнит-проверки разбора вывода pnputil без прав администратора.
if ($env:ZT9612_FUNCTIONS_ONLY -eq '1') { return }

# ================================================================== НАЧАЛО
Write-Log ('=' * 78)
Write-Log ("sign_install.ps1  Rollback={0} WhatIf={1}" -f [bool]$Rollback, [bool]$WhatIf)
Write-Log ("Хост: {0} / {1}   PowerShell {2} ({3})" -f $env:COMPUTERNAME, $env:USERNAME, $PSVersionTable.PSVersion.ToString(), $PSVersionTable.PSEdition)
Write-Log ("Корень репозитория: {0}" -f $RootDir)
Write-Log ("Журнал: {0}" -f $script:LogFile)

# ------------------------------------------------------------------ проверки состояния (только чтение)
$isAdmin  = Test-IsAdmin
$sb       = Get-SecureBootInfo
$tsNow    = Get-TestSigningActive
$sysExists = Test-Path -LiteralPath $SysPath
$infExists = Test-Path -LiteralPath $InfPath
$catExists = Test-Path -LiteralPath $CatPath
$sysSha    = Show-Sha256 -Path $SysPath

$infText  = ''
if ($infExists) { $infText = Get-Content -LiteralPath $InfPath -Raw }
$infVerOk = ($infText -match ('DriverVer\s*=\s*' + [regex]::Escape($OurInfDriverVer)))
$infCatOk = ($infText -match ('CatalogFile\s*=\s*' + [regex]::Escape($OurCatalogName)))

$sysSignedByUs = $false
if ($sysExists -and ($sysSha -ne $ExpectedSysSha256)) {
    try {
        $as = Get-AuthenticodeSignature -LiteralPath $SysPath
        if ($null -ne $as.SignerCertificate -and $as.SignerCertificate.Subject -eq $CertSubject) { $sysSignedByUs = $true }
    } catch { }
}

$existingCert = Get-OurCurrentUserCert
$certInfo = 'нет (будет создан)'
if ($null -ne $existingCert) { $certInfo = ("есть: thumbprint={0}, notAfter={1}" -f $existingCert.Thumbprint, $existingCert.NotAfter) }

$state = @{
    Rollback     = [bool]$Rollback
    IsAdmin      = $isAdmin
    SecureBoot   = $sb
    TestSign     = $tsNow
    SysExists    = $sysExists
    SysSha       = $sysSha
    SysSignedByUs = $sysSignedByUs
    InfExists    = $infExists
    InfVerOk     = $infVerOk
    InfCatOk     = $infCatOk
    CatExists    = $catExists
    CertInfo     = $certInfo
    PriorExists  = (Test-Path -LiteralPath $PriorStatePath)
}

Write-Log ("Проверка: администратор={0}; Secure Boot={1}={2}; testsigning активен={3} (источник {4}); sys есть={5}; inf есть={6}; cat есть={7}" -f `
    $(if ($isAdmin) { 'да' } else { 'НЕТ' }), $sb.Name, $sb.Value, $tsNow.Active, $tsNow.Source, $sysExists, $infExists, $catExists)
Write-Log ("Проверка: dist\sys sha256={0}" -f $(if ($sysSha) { $sysSha } else { '<нет файла>' }))
Write-Log ("Проверка: dist\sys подписан нашим сертификатом={0}; INF DriverVer={1}->{2}; INF CatalogFile={3}->{4}" -f $sysSignedByUs, $OurInfDriverVer, $infVerOk, $OurCatalogName, $infCatOk)

# ------------------------------------------------------------------ -WhatIf: только печать плана
if ($WhatIf) {
    Show-Plan -State $state
    Write-Log 'РЕЖИМ -WhatIf: никаких изменений не внесено. Код выхода: 0'
    exit 0
}

# ------------------------------------------------------------------ обязательные проверки
if (-not $isAdmin) {
    Write-Log 'ОШИБКА: требуются права администратора. Запустите PowerShell «от имени администратора» и повторите.' 'ERROR'
    Write-Log 'Код выхода: 2'
    exit 2
}

if ($Rollback) {
    $rc = Invoke-Rollback
    exit $rc
}

if ($sb.Value -eq 1) {
    Write-Log ("ОШИБКА: Secure Boot включён ({0}=1). Тестовый режим подписи при Secure Boot недоступен." -f $sb.Name) 'ERROR'
    Write-Log 'Отключите Secure Boot в настройках UEFI/BIOS, перезагрузитесь и повторите запуск. Код выхода: 3'
    exit 3
}

if (-not ($sysExists -and $infExists -and $catExists)) {
    Write-Log ("ОШИБКА: в {0} отсутствуют файлы пакета (sys={1}, inf={2}, cat={3})." -f $DistDir, $sysExists, $infExists, $catExists) 'ERROR'
    Write-Log 'Код выхода: 2'
    exit 2
}
if (-not ($infVerOk -and $infCatOk)) {
    Write-Log ("ОШИБКА: dist\{0} не соответствует ожидаемому (DriverVer={1}: {2}; CatalogFile={3}: {4})." -f $OurInfName, $OurInfDriverVer, $infVerOk, $OurCatalogName, $infCatOk) 'ERROR'
    Write-Log 'Код выхода: 2'
    exit 2
}
if (($sysSha -ne $ExpectedSysSha256) -and (-not $sysSignedByUs)) {
    Write-Log ("ОШИБКА: sha256 dist\usbwifi_ndis650.sys = {0}, ожидается {1}, и файл не подписан нашим сертификатом." -f $sysSha, $ExpectedSysSha256) 'ERROR'
    Write-Log 'Похоже, файл повреждён или заменён. Код выхода: 2'
    exit 2
}

# ------------------------------------------------------------------ [1/5] сертификат
Write-Log '--- [1/5] Сертификат тестовой подписи ---'
$cert = $existingCert
if ($null -eq $cert) {
    try {
        Write-Log ("Создаю самоподписанный сертификат кода подписи: Subject='{0}', FriendlyName='{1}', KeyUsage=DigitalSignature, Cert:\CurrentUser\My ..." -f $CertSubject, $CertFriendlyName)
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $CertSubject -FriendlyName $CertFriendlyName -KeyUsage DigitalSignature -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddYears(2)
    } catch {
        Write-Log ("ОШИБКА: не удалось создать сертификат: " + $_.Exception.Message) 'ERROR'
        exit 4
    }
} else {
    Write-Log ("Переиспользую существующий сертификат: Subject='{0}', thumbprint={1}, notAfter={2}" -f $cert.Subject, $cert.Thumbprint, $cert.NotAfter)
}
$thumb = $cert.Thumbprint
Write-Log ("Отпечаток (thumbprint) сертификата: {0}" -f $thumb)

try {
    [System.IO.File]::WriteAllBytes($CerPath, $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
    Write-Log ("Открытая часть сертификата сохранена: {0}" -f $CerPath)
} catch {
    Write-Log ("ОШИБКА: не удалось экспортировать .cer в {0}: {1}" -f $CerPath, $_.Exception.Message) 'ERROR'
    exit 4
}

# ------------------------------------------------------------------ [2/5] доверие
Write-Log '--- [2/5] Доверие к сертификату (LocalMachine\Root, LocalMachine\TrustedPublisher) ---'
try {
    $cerFresh = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($CerPath)
    foreach ($sn in @('Root', 'TrustedPublisher')) {
        try {
            $added = Add-CertToMachineStore -Cert $cerFresh -StoreName $sn
            if ($added) { Write-Log ("Сертификат добавлен в Cert:\LocalMachine\{0}" -f $sn) }
            else { Write-Log ("Сертификат уже присутствует в Cert:\LocalMachine\{0}" -f $sn) }
        } catch {
            Write-Log ("ОШИБКА: не удалось добавить сертификат в Cert:\LocalMachine\{0}: {1}" -f $sn, $_.Exception.Message) 'ERROR'
            exit 4
        }
    }
} catch {
    Write-Log ("ОШИБКА: не удалось открыть {0}: {1}" -f $CerPath, $_.Exception.Message) 'ERROR'
    exit 4
}

# ------------------------------------------------------------------ [3/5] подпись
Write-Log '--- [3/5] Подпись файлов (signtool sign /fd sha256, без метки времени) ---'
$signtool = Find-Signtool
if ($null -eq $signtool) {
    Write-Log 'ОШИБКА: signtool.exe не найден (искали в Windows Kits\10\bin\*\x64 и в PATH). Установите Windows SDK.' 'ERROR'
    exit 4
}
Write-Log ("signtool: {0}" -f $signtool)

$pfxPath = Join-Path ([System.IO.Path]::GetTempPath()) ('zt9612_' + [guid]::NewGuid().ToString('N') + '.pfx')
$pfxPassword = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
try {
    try {
        $sec = ConvertTo-SecureString -String $pfxPassword -AsPlainText -Force
        Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $sec -Force | Out-Null
    } catch {
        [System.IO.File]::WriteAllBytes($pfxPath, $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $pfxPassword))
    }
    Write-Log ("Временный PFX со случайным паролем создан: {0} (будет удалён)" -f $pfxPath)

    foreach ($target in @($SysPath, $CatPath)) {
        $leaf = Split-Path -Leaf $target
        $already = $false
        try {
            $as = Get-AuthenticodeSignature -LiteralPath $target
            if ($null -ne $as.SignerCertificate -and $as.SignerCertificate.Thumbprint -eq $thumb) { $already = $true }
        } catch { }
        if ($already) {
            Write-Log ("{0}: уже подписан нашим сертификатом — повторная подпись не требуется." -f $leaf)
            continue
        }
        Write-Log ("Подписываю {0} ..." -f $leaf)
        $r = Invoke-Native -FilePath $signtool -Arguments @('sign', '/fd', 'sha256', '/f', $pfxPath, '/p', $pfxPassword, '/d', 'ZT9612 WPA2-Enterprise test patch', $target)
        foreach ($l in $r.Output) { Write-Log ("  signtool: " + $l) }
        if ($r.ExitCode -ne 0) {
            Write-Log ("ОШИБКА: signtool sign {0} вернул код {1}" -f $leaf, $r.ExitCode) 'ERROR'
            exit 4
        }
    }

    Write-Log 'Проверка подписей: signtool verify /pa /v'
    $verifyFailed = $false
    foreach ($target in @($CatPath, $SysPath)) {
        $leaf = Split-Path -Leaf $target
        $r = Invoke-Native -FilePath $signtool -Arguments @('verify', '/pa', '/v', $target)
        foreach ($l in $r.Output) { Write-Log ("  verify[{0}]: {1}" -f $leaf, $l) }
        if ($r.ExitCode -ne 0) {
            if ($leaf -eq (Split-Path -Leaf $CatPath)) {
                Write-Log ("ОШИБКА: signtool verify /pa каталога {0} не прошёл (код {1})." -f $leaf, $r.ExitCode) 'ERROR'
                $verifyFailed = $true
            } else {
                Write-Log ("ВНИМАНИЕ: signtool verify /pa для {0} не прошёл (код {1}); для установки драйвера используется каталог." -f $leaf, $r.ExitCode) 'WARN'
            }
        } else {
            Write-Log ("Проверка подписи {0} (verify /pa): OK" -f $leaf)
        }
    }
    if ($verifyFailed) { exit 4 }
} finally {
    if (Test-Path -LiteralPath $pfxPath) { Remove-Item -LiteralPath $pfxPath -Force -ErrorAction SilentlyContinue }
    Write-Log 'Временный PFX удалён.'
}

# ------------------------------------------------------------------ [4/5] testsigning
Write-Log '--- [4/5] Тестовый режим подписи (bcdedit testsigning) ---'
if (-not (Test-Path -LiteralPath $PriorStatePath)) {
    $bcd = Get-TestsigningStored
    $ciHex = $null
    if ($null -ne $tsNow.Options) { $ciHex = ('0x{0:X}' -f [uint32]$tsNow.Options) }
    $priorObj = [ordered]@{
        captured_at                = (Get-Date).ToString('o')
        computer                   = $env:COMPUTERNAME
        user                       = $env:USERNAME
        secure_boot_registry_name  = $sb.Name
        secure_boot_value          = $sb.Value
        testsigning_stored_bcdedit = $bcd.Value
        testsigning_active_before  = $tsNow.Active
        code_integrity_options     = $ciHex
        bcdedit_current_raw        = $bcd.Raw
    }
    try {
        $json = $priorObj | ConvertTo-Json -Depth 5
        [System.IO.File]::WriteAllText($PriorStatePath, $json, (New-Object System.Text.UTF8Encoding($false)))
        Write-Log ("Состояние ДО установки сохранено: {0} (testsigning сохранённое={1}, активно в загрузке={2})" -f $PriorStatePath, $bcd.Value, $tsNow.Active)
    } catch {
        Write-Log ("Не удалось записать {0}: {1}" -f $PriorStatePath, $_.Exception.Message) 'WARN'
    }
} else {
    Write-Log ("Файл {0} уже существует — сохраняю самое первое состояние без изменений." -f $PriorStatePath)
}

$r = Invoke-Native -FilePath 'bcdedit.exe' -Arguments @('/set', 'testsigning', 'on')
foreach ($l in $r.Output) { Write-Log ("  bcdedit: " + $l) }
if ($r.ExitCode -ne 0) {
    Write-Log ("ОШИБКА: bcdedit /set testsigning on вернул код {0}" -f $r.ExitCode) 'ERROR'
    exit 4
}

$tsAfter = Get-TestSigningActive
if ($null -ne $tsAfter.Options) {
    Write-Log ("testsigning активен в текущей загрузке: {0} (источник {1}, CodeIntegrityOptions=0x{2:X})" -f $tsAfter.Active, $tsAfter.Source, [uint32]$tsAfter.Options)
} else {
    Write-Log ("testsigning активен в текущей загрузке: {0} (источник {1})" -f $tsAfter.Active, $tsAfter.Source)
}
if (-not ($tsAfter.Active -eq $true)) {
    Write-Log 'ЭТАП 1/2 ЗАВЕРШЁН: сертификат создан и добавлен в доверенные, файлы подписаны, testsigning включён в конфигурацию загрузки.'
    Write-Log 'ТРЕБУЕТСЯ ПЕРЕЗАГРУЗКА: тестовый режим подписи ещё не активен в текущей загрузке.'
    Write-Log 'После перезагрузки запустите этот скрипт ещё раз — он выполнит установку драйвера (этап 2/2) и соберёт отчёты.'
    Write-Log 'Код выхода: 10 (требуется перезагрузка)'
    exit 10
}

# ------------------------------------------------------------------ [5/5] установка драйвера
Write-Log '--- [5/5] Установка драйвера (pnputil /add-driver ... /install) ---'
$r = Invoke-Native -FilePath 'pnputil.exe' -Arguments @('/add-driver', $InfPath, '/install')
foreach ($l in $r.Output) { Write-Log ("  pnputil: " + $l) }
if ($r.ExitCode -ne 0) {
    Write-Log ("ВНИМАНИЕ: pnputil /add-driver вернул код {0} — проверяю по pnputil /enum-drivers, установился ли пакет." -f $r.ExitCode) 'WARN'
}

# ------------------------------------------------------------------ отчёты
Write-Log '--- Отчёты ---'
$enum = Invoke-Native -FilePath 'pnputil.exe' -Arguments @('/enum-drivers')
$enumText = ($enum.Output -join "`r`n")
try {
    [System.IO.File]::WriteAllText($EnumDriversPath, $enumText, (New-Object System.Text.UTF8Encoding($false)))
    Write-Log ("pnputil /enum-drivers сохранён: {0}" -f $EnumDriversPath)
} catch {
    Write-Log ("Не удалось сохранить {0}: {1}" -f $EnumDriversPath, $_.Exception.Message) 'WARN'
}
$pkgs = @(Get-OurDriverStorePackages -EnumLines $enum.Output)
if ($pkgs.Count -eq 0) {
    Write-Log ("ОШИБКА: наш пакет ({0}, версия {1}) не найден в хранилище драйверов после установки." -f $OurInfName, $OurDriverVer) 'ERROR'
    Write-Log 'Код выхода: 5'
    exit 5
}
foreach ($p in $pkgs) {
    Write-Log ("Наш пакет в хранилище драйверов: {0} (исходное имя {1}, версия {2})" -f $p.PublishedName, $OurInfName, $OurDriverVer)
}

$devs = @()
try {
    $devs = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object { $_.InstanceId -like $HwidFilter })
} catch {
    Write-Log ("Get-PnpDevice: " + $_.Exception.Message) 'WARN'
}
if ($devs.Count -eq 0) {
    Write-Log ("Устройство {0} не найдено (адаптер не подключён?)." -f $HwidFilter) 'WARN'
}
foreach ($d in $devs) {
    Write-Log ("PnP: Status={0}; Class={1}; FriendlyName='{2}'; InstanceId={3}; Problem={4}" -f $d.Status, $d.Class, $d.FriendlyName, $d.InstanceId, $d.Problem)
    try {
        $ver  = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction Stop).Data
        $infp = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction Stop).Data
        $prov = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverProvider' -ErrorAction Stop).Data
        Write-Log ("Драйвер устройства: Version={0}; InfPath={1}; Provider='{2}'" -f $ver, $infp, $prov)
    } catch {
        Write-Log ("Не удалось прочитать свойства драйвера устройства: " + $_.Exception.Message) 'WARN'
    }
}

$errFile = Join-Path ([System.IO.Path]::GetTempPath()) ('zt9612_netsh_' + [guid]::NewGuid().ToString('N') + '.err')
try {
    $p = Start-Process -FilePath 'netsh.exe' -ArgumentList @('wlan', 'show', 'drivers') -RedirectStandardOutput $ShowDriversPath -RedirectStandardError $errFile -NoNewWindow -Wait -PassThru
    Write-Log ("netsh wlan show drivers -> {0} (код {1})" -f $ShowDriversPath, $p.ExitCode)
    if (Test-Path -LiteralPath $errFile) {
        $errText = (Get-Content -LiteralPath $errFile -Raw -ErrorAction SilentlyContinue)
        if ($errText -and $errText.Trim().Length -gt 0) { Write-Log ("netsh stderr: " + $errText.Trim()) 'WARN' }
    }
} catch {
    Write-Log ("Не удалось выполнить netsh wlan show drivers: " + $_.Exception.Message) 'WARN'
} finally {
    if (Test-Path -LiteralPath $errFile) { Remove-Item -LiteralPath $errFile -Force -ErrorAction SilentlyContinue }
}

$netshHasNewVer = $false
if (Test-Path -LiteralPath $ShowDriversPath) {
    try {
        $sd = @(Get-Content -LiteralPath $ShowDriversPath -Encoding OEM -ErrorAction Stop)
        foreach ($l in $sd) {
            if ($l -match [regex]::Escape($OurDriverVer)) { $netshHasNewVer = $true; Write-Log ("  netsh: " + $l.Trim()) }
        }
        if (-not $netshHasNewVer) {
            foreach ($l in $sd) {
                if ($l -match 'usbwifi_ndis650' -or $l -match '22\.52\.6\.815') { Write-Log ("  netsh: " + $l.Trim()) }
            }
        }
    } catch {
        Write-Log ("Не удалось прочитать {0}: {1}" -f $ShowDriversPath, $_.Exception.Message) 'WARN'
    }
}

# ------------------------------------------------------------------ итог
Write-Log '==================== ИТОГ ===================='
Write-Log ("Пакет драйвера  : {0} {1} -> {2}" -f $OurInfName, $OurDriverVer, (($pkgs | ForEach-Object { $_.PublishedName }) -join ', '))
Write-Log ("Сертификат       : {0} (thumbprint {1})" -f $CertSubject, $thumb)
Write-Log ("Тестовый режим   : активен (testsigning=on)" )
Write-Log ("Файл отчёта netsh: {0}" -f $ShowDriversPath)
Write-Log ("Журнал           : {0}" -f $script:LogFile)
if ($netshHasNewVer) {
    Write-Log ("netsh wlan show drivers уже показывает версию {0}." -f $OurDriverVer)
} else {
    Write-Log ("ВНИМАНИЕ: netsh wlan show drivers пока не показывает версию {0} — переподключите адаптер (или перезагрузите ПК) и проверьте снова." -f $OurDriverVer) 'WARN'
}
Write-Log 'Проверьте подключение к сети IKBFU-WiFi (WPA2-Enterprise, PEAP/MSCHAPv2) и к обычной сети WPA2-PSK.'
Write-Log 'ГОТОВО: УСТАНОВКА ЗАВЕРШЕНА. Код выхода: 0'
exit 0
