#requires -Version 5.1
<#
.SYNOPSIS
    Удаление (откат) драйвера ZT9612-WPA2E: удаляет ТОЛЬКО наш пакет
    usbwifi_ndis650.inf версии 22.52.6.816, возвращает тестовый режим подписи
    в состояние ДО установки и удаляет тестовый сертификат CN=ZT9612 Test Patch.

.DESCRIPTION
    Шаги:
      1. pnputil /enum-drivers -> найти пакеты, у которых исходное имя
         usbwifi_ndis650.inf И версия 22.52.6.816; для каждого
         "pnputil /delete-driver <oemNNN.inf> /uninstall /force".
         Пакет поставщика (usbwifi_ndis650.inf версии 22.52.6.815) НЕ затрагивается.
      2. Если %ProgramData%\ZT9612-WPA2E\prior_state.json существует и установщик
         включал тестовый режим подписи -> "bcdedit /set testsigning on|off"
         (значение, которое было ДО установки: testsigning_prior_bcdedit; иначе off).
         Если prior_state.json нет — bcdedit не вызывается (скрипт не знает, включал ли
         установщик тестовый режим).
      3. Удалить сертификат CN=ZT9612 Test Patch по сохранённому отпечатку
         (cert_thumbprint из prior_state.json; дополнительно — найденные по Subject
         сертификаты с этим именем) из Cert:\LocalMachine\Root,
         Cert:\LocalMachine\TrustedPublisher, Cert:\CurrentUser\My.
      4. Удалить подписанные копии в %ProgramData%\ZT9612-WPA2E\work\ (и stage\),
         если они есть; prior_state.json и журналы остаются.
      5. Напечатать итог и попросить перезагрузить ПК.

    Параметры:
      -WhatIf   только печатает план; работает БЕЗ прав администратора, ничего не меняет
                (не создаёт каталогов и журналов), код выхода 0.

    Коды выхода:
      0  успех / -WhatIf (план)
      2  нет прав администратора
      6  хотя бы один шаг завершился с ошибкой (см. строки ERROR в выводе)

    Журнал (при реальном запуске): %ProgramData%\ZT9612-WPA2E\uninstall.log (UTF-8).

.NOTES
    Файл скрипта: UTF-8 с BOM, совместим с Windows PowerShell 5.1 и PowerShell 7.
#>
param(
    [switch]$WhatIf
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------ пути и константы
$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$DataDir        = Join-Path $env:ProgramData 'ZT9612-WPA2E'
$WorkDir        = Join-Path $DataDir 'work'
$StageDir       = Join-Path $DataDir 'stage'
$PriorStatePath = Join-Path $DataDir 'prior_state.json'
$LogFilePath    = Join-Path $DataDir 'uninstall.log'

$InfFileName           = 'usbwifi_ndis650.inf'
$ExpectedDriverVersion = '22.52.6.816'
$CertSubject           = 'CN=ZT9612 Test Patch'
$HwidFilter            = 'USB\VID_350B&PID_9612*'

$script:LogFile = $null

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

function Enable-FileLog {
    param([string]$Path)
    try {
        if (-not (Test-Path -LiteralPath (Split-Path -Parent $Path))) {
            New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force | Out-Null
        }
        $script:LogFile = $Path
        if (-not (Test-Path -LiteralPath $Path)) {
            [System.IO.File]::WriteAllText($Path, '', (New-Object System.Text.UTF8Encoding($false)))
        }
    } catch {
        $script:LogFile = $null
        Write-Host ("[WARN ] Не удалось открыть журнал {0}: {1}" -f $Path, $_.Exception.Message)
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

function Get-DriverStorePackages {
    param([string[]]$EnumLines)
    $result = @()
    $blocks = @()
    $cur = New-Object System.Collections.ArrayList
    foreach ($l in $EnumLines) {
        if ([string]::IsNullOrWhiteSpace($l)) {
            if ($cur.Count -gt 0) { $blocks += , @($cur.ToArray()); $cur.Clear() }
        } else {
            [void]$cur.Add($l)
        }
    }
    if ($cur.Count -gt 0) { $blocks += , @($cur.ToArray()) }
    foreach ($b in $blocks) {
        # Разбор по структуре блока (локаль вывода pnputil зависит от кодовой страницы консоли):
        #   строка 0: <Опубликованное имя|Published Name>: oemNNN.inf
        #   строка 1: <Исходное имя|Original Name>: <name>.inf
        #   одна из строк: <Версия драйвера|Driver Version>: MM/DD/YYYY A.B.C.D
        if ($b.Count -lt 3) { continue }
        $vals = @()
        foreach ($line in $b) {
            $pos = $line.LastIndexOf(':')
            if ($pos -gt 0) { $vals += $line.Substring($pos + 1).Trim() } else { $vals += '' }
        }
        $published = [string]$vals[0]
        $original = [string]$vals[1]
        $version = ''
        foreach ($v in $vals) {
            if ($v -match '^[0-9]{1,2}/[0-9]{1,2}/[0-9]{4}\s+([0-9][0-9\.]*)$') { $version = $Matches[1] }
        }
        if ($published -notmatch '^oem\d+\.inf$') { continue }
        $result += [pscustomobject]@{ PublishedName = $published; OriginalName = $original; Version = $version }
    }
    return $result
}

function Get-OurStorePackages {
    param([string[]]$EnumLines)
    $all = @(Get-DriverStorePackages -EnumLines $EnumLines)
    $res = @()
    foreach ($p in $all) {
        if (($p.OriginalName -ieq $InfFileName) -and ($p.Version -eq $ExpectedDriverVersion) -and ($p.PublishedName -match '^oem\d+\.inf$')) {
            $res += $p
        }
    }
    return $res
}

function Get-CertThumbsBySubject {
    param([string[]]$Stores)
    $res = @()
    foreach ($spec in $Stores) {
        $loc = 'LocalMachine'
        $sn = $spec
        if ($spec -like 'CurrentUser*') { $loc = 'CurrentUser'; $sn = $spec.Substring('CurrentUser'.Length) }
        try {
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($sn, $loc)
            $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
            try {
                foreach ($c in @($store.Certificates)) {
                    if ($c.Subject -eq $CertSubject) { $res += [pscustomobject]@{ Thumbprint = [string]$c.Thumbprint; Store = ('{0}\{1}' -f $loc, $sn) } }
                }
            } finally { $store.Close() }
        } catch { }
    }
    return $res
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
        Write-Log ("Не удалось удалить сертификат из Cert:\{0}\{1}: {2}" -f $Location, $StoreName, $_.Exception.Message) 'WARN'
    }
    return $removed
}

function Get-PriorState {
    $res = [pscustomobject]@{ Exists = $false; Thumbprint = ''; TestsPrior = $null; PackageVersion = ''; Error = '' }
    if (-not (Test-Path -LiteralPath $PriorStatePath)) { return $res }
    $res.Exists = $true
    try {
        $prior = Get-Content -LiteralPath $PriorStatePath -Raw -Encoding UTF8 | ConvertFrom-Json
        $pThumb = $prior.PSObject.Properties['cert_thumbprint']
        if ($null -ne $pThumb -and $null -ne $pThumb.Value) { $res.Thumbprint = [string]$pThumb.Value }
        $pVer = $prior.PSObject.Properties['package_version']
        if ($null -ne $pVer -and $null -ne $pVer.Value) { $res.PackageVersion = [string]$pVer.Value }
        $pTs = $prior.PSObject.Properties['testsigning_prior_bcdedit']
        if ($null -ne $pTs) { $res.TestsPrior = $pTs.Value }
    } catch {
        $res.Error = $_.Exception.Message
    }
    return $res
}

function Get-GatherState {
    $enum = Invoke-Native -FilePath 'pnputil.exe' -Arguments @('/enum-drivers')
    $all = @()
    if ($enum.ExitCode -eq 0) { $all = @(Get-DriverStorePackages -EnumLines $enum.Output) }
    $our = @($all | Where-Object { ($_.OriginalName -ieq $InfFileName) -and ($_.Version -eq $ExpectedDriverVersion) })
    $vendor = @($all | Where-Object { ($_.OriginalName -ieq $InfFileName) -and ($_.Version -ne $ExpectedDriverVersion) })
    $prior = Get-PriorState
    $stores = @('Root', 'TrustedPublisher', 'CurrentUser\My')
    $subjectCerts = @(Get-CertThumbsBySubject -Stores $stores)
    $adapter = $null
    try {
        if ($null -ne (Get-Command 'Get-PnpDevice' -ErrorAction SilentlyContinue)) {
            $adapter = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object { $_.InstanceId -like $HwidFilter })
        }
    } catch { $adapter = $null }
    return [pscustomobject]@{
        IsAdmin      = (Test-IsAdmin)
        EnumExit     = $enum.ExitCode
        OurPkgs      = $our
        VendorPkgs   = $vendor
        Prior        = $prior
        SubjectCerts = $subjectCerts
        Adapter      = $adapter
        WorkExists   = (Test-Path -LiteralPath $WorkDir)
        StageExists  = (Test-Path -LiteralPath $StageDir)
    }
}

function Show-Plan {
    param($S)
    Write-Log '==================== ПЛАН УДАЛЕНИЯ (-WhatIf). Ничего не выполняется. ===================='
    Write-Log ("Права администратора : {0}" -f $(if ($S.IsAdmin) { 'да' } else { 'нет (реальное удаление требует администратора)' }))
    Write-Log ("Каталог данных       : {0} (в -WhatIf не создаётся)" -f $DataDir)
    if ($S.OurPkgs.Count -gt 0) {
        Write-Log ("Найти в хранилище    : пакет(ы) {0} ({1} {2}) -> pnputil /delete-driver <oemNNN.inf> /uninstall /force" -f (($S.OurPkgs | ForEach-Object { $_.PublishedName }) -join ', '), $InfFileName, $ExpectedDriverVersion)
    } else {
        Write-Log ("Найти в хранилище    : пакет {0} версии {1} не найден — удалять нечего" -f $InfFileName, $ExpectedDriverVersion)
    }
    if ($S.VendorPkgs.Count -gt 0) {
        Write-Log ("Пакет вендора        : {0} — НЕ затрагивается" -f (($S.VendorPkgs | ForEach-Object { $_.PublishedName + ' ' + $_.Version }) -join ', '))
    }
    Write-Log ("prior_state.json     : есть={0} ({1})" -f $S.Prior.Exists, $PriorStatePath)
    if ($S.Prior.Exists) {
        $tsVal = if ($S.Prior.TestsPrior -eq $true) { 'on' } else { 'off' }
        Write-Log ("  testsigning        : будет возвращён в '{0}' (сохранённое значение testsigning_prior_bcdedit={1}); bcdedit /set testsigning {0}" -f $tsVal, $S.Prior.TestsPrior)
        if ($S.Prior.Thumbprint) { Write-Log ("  отпечаток сертификата из prior_state: {0}" -f $S.Prior.Thumbprint) }
        if ($S.Prior.Error) { Write-Log ("  ошибка чтения prior_state.json: {0}" -f $S.Prior.Error) 'WARN' }
    } else {
        Write-Log '  testsigning не меняется (prior_state.json отсутствует — установщик не сохранял исходное состояние)'
    }
    if ($S.SubjectCerts.Count -gt 0) {
        Write-Log ("Сертификаты '{0}' : найдены в {1}" -f $CertSubject, (($S.SubjectCerts | ForEach-Object { $_.Store + ' (' + $_.Thumbprint + ')' }) -join '; '))
    } else {
        Write-Log ("Сертификаты '{0}' : в хранилищах Root / TrustedPublisher / CurrentUser\My не найдены" -f $CertSubject)
    }
    Write-Log ("Подписанные копии    : work\={0}; stage\={1}" -f $S.WorkExists, $S.StageExists)
    if ($null -ne $S.Adapter) { Write-Log ("Адаптер ZT9612       : найден ({0} шт.)" -f $S.Adapter.Count) } else { Write-Log 'Адаптер ZT9612       : не определён' }
    Write-Log 'Шаги удаления:'
    Write-Log ("  1. для каждого пакета {0} версии {1}: pnputil /delete-driver <oemNNN.inf> /uninstall /force" -f $InfFileName, $ExpectedDriverVersion)
    Write-Log '  2. если prior_state.json есть: bcdedit /set testsigning on|off (значение ДО установки)'
    Write-Log ("  3. удалить сертификат '{0}' по отпечатку из Cert:\LocalMachine\Root, Cert:\LocalMachine\TrustedPublisher, Cert:\CurrentUser\My" -f $CertSubject)
    Write-Log '  4. удалить подписанные копии в %ProgramData%\ZT9612-WPA2E\work\ и stage\ (prior_state.json и журналы остаются)'
    Write-Log '  5. итог + «перезагрузите ПК»; код выхода 0 (6 при ошибке любого шага)'
}

# ================================================================== НАЧАЛО
Write-Log ('=' * 78)
Write-Log ("Uninstall-ZT9612-WPA2E.ps1  WhatIf={0}" -f [bool]$WhatIf)
Write-Log ("Хост: {0} / {1}   PowerShell {2} ({3})" -f $env:COMPUTERNAME, $env:USERNAME, $PSVersionTable.PSVersion.ToString(), $PSVersionTable.PSEdition)

$state = Get-GatherState

if ($WhatIf) {
    Show-Plan -S $state
    Write-Log 'РЕЖИМ -WhatIf: никаких изменений не внесено. Код выхода: 0'
    exit 0
}

if (-not $state.IsAdmin) {
    Write-Log 'ОШИБКА: требуются права администратора. Нажмите правой кнопкой на uninstall.cmd -> «Запуск от имени администратора» и повторите. Код выхода: 2' 'ERROR'
    exit 2
}

Enable-FileLog -Path $LogFilePath
Write-Log ("Журнал: {0}" -f $script:LogFile)
Write-Log ("Пакетов нашего драйвера в хранилище: {0}; prior_state.json: есть={1}; сертификатов '{2}': {3}; work\={4}; stage\={5}" -f $state.OurPkgs.Count, $state.Prior.Exists, $CertSubject, $state.SubjectCerts.Count, $state.WorkExists, $state.StageExists)

$fail = $false
$deleted = 0

# ------------------------------------------------------------------ [1] пакет драйвера
Write-Log '--- [1/4] Удаление нашего пакета драйвера из хранилища (pnputil) ---'
if ($state.OurPkgs.Count -eq 0) {
    Write-Log ("Наш пакет ({0} {1}) в хранилище драйверов не найден — удалять нечего." -f $InfFileName, $ExpectedDriverVersion)
}
foreach ($p in $state.OurPkgs) {
    $pub = $p.PublishedName
    if ($pub -notmatch '^oem\d+\.inf$') {
        Write-Log ("Пропуск: недопустимое опубликованное имя '{0}'" -f $pub) 'WARN'
        continue
    }
    Write-Log ("pnputil /delete-driver {0} /uninstall /force   (наш пакет {1} {2})" -f $pub, $InfFileName, $ExpectedDriverVersion)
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
if ($state.VendorPkgs.Count -gt 0) {
    Write-Log ("Пакет вендора ({0}) не затрагивался." -f (($state.VendorPkgs | ForEach-Object { $_.PublishedName + ' ' + $_.Version }) -join ', '))
}

# ------------------------------------------------------------------ [2] testsigning
Write-Log '--- [2/4] Возврат тестового режима подписи (bcdedit) ---'
$tsText = 'не изменялся'
if ($state.Prior.Exists) {
    $restoreOn = ($state.Prior.TestsPrior -eq $true)
    $tsVal = if ($restoreOn) { 'on' } else { 'off' }
    $r = Invoke-Native -FilePath 'bcdedit.exe' -Arguments @('/set', 'testsigning', $tsVal)
    foreach ($l in $r.Output) { Write-Log ("  bcdedit: " + $l) }
    if ($r.ExitCode -ne 0) {
        Write-Log ("bcdedit /set testsigning {0} вернул код {1}" -f $tsVal, $r.ExitCode) 'ERROR'
        $fail = $true
        $tsText = ('ошибка (код ' + $r.ExitCode + ')')
    } else {
        Write-Log ("testsigning установлен в '{0}' (состояние ДО установки). Изменение вступит в силу после перезагрузки." -f $tsVal)
        $tsText = ("'$tsVal'")
    }
} else {
    Write-Log 'prior_state.json отсутствует — bcdedit не вызывается (неизвестно, включал ли установщик тестовый режим).'
}

# ------------------------------------------------------------------ [3] сертификат
Write-Log '--- [3/4] Удаление тестового сертификата по отпечатку ---'
$thumbs = New-Object System.Collections.Generic.List[string]
if ($state.Prior.Exists -and $state.Prior.Thumbprint) {
    $t = $state.Prior.Thumbprint.Trim().ToUpperInvariant()
    if ($t.Length -gt 0 -and (-not $thumbs.Contains($t))) { $thumbs.Add($t) }
}
foreach ($sc in $state.SubjectCerts) {
    $t = ([string]$sc.Thumbprint).Trim().ToUpperInvariant()
    if ($t.Length -gt 0 -and (-not $thumbs.Contains($t))) { $thumbs.Add($t) }
}
if ($thumbs.Count -eq 0) {
    Write-Log ("Сертификат '{0}' не найден ни в одном хранилище — удалять нечего." -f $CertSubject)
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
        if ($n -eq 0) { Write-Log ("Сертификат {0} в хранилищах уже отсутствует." -f $t) }
    }
}

# ------------------------------------------------------------------ [4] копии в work\ / stage\
Write-Log '--- [4/4] Удаление подписанных копий (work\, stage\) ---'
foreach ($d in @($WorkDir, $StageDir)) {
    if (Test-Path -LiteralPath $d) {
        try {
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction Stop
            Write-Log ("Удалена папка {0}" -f $d)
        } catch {
            Write-Log ("Не удалось удалить {0}: {1}" -f $d, $_.Exception.Message) 'ERROR'
            $fail = $true
        }
    } else {
        Write-Log ("Папка {0} отсутствует — нечего удалять." -f $d)
    }
}

# ------------------------------------------------------------------ итог
Write-Log '-------------------- ИТОГ УДАЛЕНИЯ --------------------'
Write-Log ("Удалено наших пакетов драйвера : {0}" -f $deleted)
Write-Log ("testsigning                    : {0}" -f $tsText)
Write-Log ("Сертификат '{0}' : удалён из LocalMachine\Root, LocalMachine\TrustedPublisher, CurrentUser\My (по отпечатку)" -f $CertSubject)
Write-Log 'Пакет поставщика (22.52.6.815): не затрагивался'
Write-Log 'Файлы распакованного архива (files\, скрипты) не изменялись.'
if ($script:LogFile) { Write-Log ("Журнал                         : {0}" -f $script:LogFile) }
if ($fail) {
    Write-Log 'УДАЛЕНИЕ ЗАВЕРШЕНО С ОШИБКАМИ (см. строки ERROR выше). Перезагрузите ПК. Код выхода: 6' 'ERROR'
    exit 6
}
Write-Log 'УДАЛЕНИЕ ВЫПОЛНЕНО. Перезагрузите ПК, чтобы изменения вступили в силу. Код выхода: 0'
exit 0
