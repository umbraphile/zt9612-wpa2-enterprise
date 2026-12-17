#requires -Version 5.1
<#
.SYNOPSIS
    Установщик драйвера ZT9612-WPA2E (WPA2-Enterprise / 802.1X) для адаптера ZT9612
    (USB\VID_350B&PID_9612) на Windows 10/11 x64.

.DESCRIPTION
    Скрипт сам определяет, чем подписан каталог пакета files\<CatalogFile>:

    * ДОВЕРЕННЫЙ РЕЖИМ (Trusted): каталог подписан Microsoft (Get-AuthenticodeSignature
      = Valid, в Subject сертификата подписи есть "Microsoft"). В этом режиме НЕ
      используются bcdedit, тестовый режим подписи и самоподписанные сертификаты —
      выполняется только "pnputil /add-driver files\usbwifi_ndis650.inf /install",
      затем проверяются версия драйвера и состояние устройства. Хеш .sys в этом режиме
      печатается, но НЕ является условием успеха (Microsoft переподписывает бинарь,
      sha256 меняется — это нормально).

    * ТЕСТОВЫЙ РЕЖИМ (Test): каталог не подписан Microsoft. Установка в обычном режиме
      невозможна — скрипт откажется работать (код 2), пока не указан параметр
      -AllowTestSigning. С ним: проверяется sha256 .sys (этапная тестовая сборка),
      предупреждение о водяном знаке/снижении защиты ядра/тестовом режиме, запрос
      подтверждения (обходится -Force), самоподписанный сертификат кода подписи
      CN=ZT9612 Test Patch в CurrentUser\My, импорт открытой части в LocalMachine\Root
      и LocalMachine\TrustedPublisher, подпись КОПИЙ файлов в
      %ProgramData%\ZT9612-WPA2E\work\ через signtool (временный PFX удаляется),
      сохранение исходного состояния в prior_state.json, "bcdedit /set testsigning on".
      Если тестовый режим ещё не активен в текущей загрузке — печатается
      "ТРЕБУЕТСЯ ПЕРЕЗАГРУЗКА" и код выхода 10 (этап 1/2). После перезагрузки повторный
      запуск с теми же параметрами переиспользует уже подписанные копии, ставит драйвер
      через pnputil и проверяет версию 22.52.6.816 (этап 2/2, код 0).
      Файлы в распакованном архиве (files\) никогда не изменяются.

    Параметры:
      -WhatIf            только печатает план; работает БЕЗ прав администратора, ничего
                         не меняет (не создаёт каталогов, не пишет журнал), код 0.
      -AllowTestSigning  разрешить тестовый (недоверенный) путь установки.
      -Force             не спрашивать подтверждение в тестовом режиме.
      -Rollback          не поддерживается этим скриптом; для удаления используйте
                         Uninstall-ZT9612-WPA2E.ps1 (uninstall.cmd).

    Коды выхода:
      0   успех / -WhatIf (план)
      2   не выполнены предпосылки: нет прав администратора, нет файлов пакета,
          неподходящий INF, неверный sha256 .sys в тестовом режиме, отказ без
          -AllowTestSigning, отмена пользователем, недопустимый параметр
      3   неподдерживаемая ОС (нужна x64 Windows 10/11) или включён Secure Boot
          (тестовая подпись при Secure Boot недоступна)
      4   ошибка сертификата / подписи / bcdedit (тестовый режим)
      5   ошибка установки драйвера (pnputil или пакет не появился в хранилище,
          либо устройство осталось на другой версии драйвера)
      10  этап 1/2 тестового режима: testsigning включён, ТРЕБУЕТСЯ ПЕРЕЗАГРУЗКА

    Журнал (только при реальном запуске от администратора):
      %ProgramData%\ZT9612-WPA2E\install.log — UTF-8, дублирует вывод в консоль.
      В режиме -WhatIf журнал не создаётся.

.NOTES
    Файл скрипта: UTF-8 с BOM, совместим с Windows PowerShell 5.1 и PowerShell 7.
#>
param(
    [switch]$WhatIf,
    [switch]$AllowTestSigning,
    [switch]$Force,
    [switch]$Rollback
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ------------------------------------------------------------------ пути и константы
$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$FilesDir        = Join-Path $ScriptDir 'files'
$DataDir         = Join-Path $env:ProgramData 'ZT9612-WPA2E'
$WorkDir         = Join-Path $DataDir 'work'
$PriorStatePath  = Join-Path $DataDir 'prior_state.json'
$CerPath         = Join-Path $DataDir 'ZT9612-Test-Patch.cer'
$LogFilePath     = Join-Path $DataDir 'install.log'

$InfFileName           = 'usbwifi_ndis650.inf'
$SysFileName           = 'usbwifi_ndis650.sys'
$DefaultCatalogName    = 'usbwifi_ndis650_patched.cat'
$AltCatalogName        = 'usbwifi_ndis650.cat'
$ExpectedSysSha256     = 'e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d'
$ExpectedDriverVersion = '22.52.6.816'
$ExpectedInfDriverVer  = '12/17/2026,22.52.6.816'
$CertSubject           = 'CN=ZT9612 Test Patch'
$CertFriendlyName      = 'ZT9612-Test-Patch'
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
        $enc = New-Object System.Text.UTF8Encoding($false)
        if (-not (Test-Path -LiteralPath $Path)) {
            [System.IO.File]::WriteAllText($Path, '', $enc)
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
    try {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        try {
            $found = @($store.Certificates | Where-Object { $_.Subject -eq $CertSubject -and $_.HasPrivateKey })
        } finally { $store.Close() }
    } catch {
        Write-Log ("Не удалось прочитать Cert:\CurrentUser\My: " + $_.Exception.Message) 'WARN'
        return $null
    }
    if ($found.Count -eq 0) { return $null }
    return ($found | Sort-Object NotAfter -Descending | Select-Object -First 1)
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

function Get-Sha256 {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower() } catch { return '' }
}

function Get-CatalogChoice {
    # Возвращает имя каталога из INF (CatalogFile=...) и фактический файл в files\.
    $infPath = Join-Path $FilesDir $InfFileName
    $name = $DefaultCatalogName
    $fromInf = $false
    if (Test-Path -LiteralPath $infPath) {
        try {
            $text = Get-Content -LiteralPath $infPath -Raw -ErrorAction Stop
            if ($text -match '(?im)^\s*CatalogFile\s*=\s*"?([^\r\n"]+?)"?\s*$') {
                $name = $Matches[1].Trim()
                $fromInf = $true
            }
        } catch { }
    }
    $primary = Join-Path $FilesDir $name
    if (Test-Path -LiteralPath $primary) {
        return [pscustomobject]@{ InfName = $name; Path = $primary; FileName = $name; Exists = $true; NameMatchesInf = $true; CatalogFromInf = $fromInf }
    }
    $alt = Join-Path $FilesDir $AltCatalogName
    if (Test-Path -LiteralPath $alt) {
        return [pscustomobject]@{ InfName = $name; Path = $alt; FileName = $AltCatalogName; Exists = $true; NameMatchesInf = ($AltCatalogName -eq $name); CatalogFromInf = $fromInf }
    }
    return [pscustomobject]@{ InfName = $name; Path = $primary; FileName = $name; Exists = $false; NameMatchesInf = $true; CatalogFromInf = $fromInf }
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
        # Разбор по структуре блока, а не по локализованным подписям (вывод pnputil бывает
        # и по-русски, и по-английски в зависимости от кодовой страницы консоли):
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
        $text = ($b -join "`n")
        $result += [pscustomobject]@{ PublishedName = $published; OriginalName = $original; Version = $version; Text = $text }
    }
    return $result
}

function Get-OurStorePackages {
    param([string[]]$EnumLines)
    $all = @(Get-DriverStorePackages -EnumLines $EnumLines)
    $res = @()
    foreach ($p in $all) {
        if ($p.OriginalName -ieq $InfFileName -and $p.Version -eq $ExpectedDriverVersion -and $p.PublishedName -match '^oem\d+\.inf$') {
            $res += $p
        }
    }
    return $res
}

function Get-AdapterState {
    $state = [pscustomobject]@{
        ApiAvailable = $false
        Devices      = @()
        Error        = ''
    }
    $cmd = Get-Command 'Get-PnpDevice' -ErrorAction SilentlyContinue
    if ($null -eq $cmd) { $state.Error = 'командлет Get-PnpDevice недоступен в этой системе'; return $state }
    $state.ApiAvailable = $true
    try {
        $devs = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object { $_.InstanceId -like $HwidFilter })
        $list = @()
        foreach ($d in $devs) {
            $ver = ''
            $infp = ''
            $prov = ''
            try { $ver = [string](Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction Stop).Data } catch { }
            try { $infp = [string](Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction Stop).Data } catch { }
            try { $prov = [string](Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_DriverProvider' -ErrorAction Stop).Data } catch { }
            $list += [pscustomobject]@{
                InstanceId  = [string]$d.InstanceId
                FriendlyName = [string]$d.FriendlyName
                Status      = [string]$d.Status
                Class       = [string]$d.Class
                Problem     = [string]$d.Problem
                DriverVersion = $ver
                DriverInf   = $infp
                DriverProvider = $prov
            }
        }
        $state.Devices = $list
    } catch {
        $state.Error = $_.Exception.Message
    }
    return $state
}

function Show-AdapterState {
    param($Adapter)
    if (-not $Adapter.ApiAvailable) {
        Write-Log ("Проверка адаптера: {0}" -f $Adapter.Error) 'WARN'
        return
    }
    if ($null -ne $Adapter.Error -and $Adapter.Error.Length -gt 0) {
        Write-Log ("Проверка адаптера: ошибка Get-PnpDevice: {0}" -f $Adapter.Error) 'WARN'
        return
    }
    if ($Adapter.Devices.Count -eq 0) {
        Write-Log ("Адаптер ZT9612 ({0}) сейчас не подключён/не найден. Это не мешает установить пакет драйвера в хранилище: при подключении адаптера Windows подхватит его автоматически." -f $HwidFilter) 'WARN'
        return
    }
    foreach ($d in $Adapter.Devices) {
        Write-Log ("Адаптер: '{0}' | Status={1} | Class={2} | Problem={3} | InstanceId={4}" -f $d.FriendlyName, $d.Status, $d.Class, $d.Problem, $d.InstanceId)
        Write-Log ("  драйвер сейчас: Version={0}; InfPath={1}; Provider='{2}'" -f $d.DriverVersion, $d.DriverInf, $d.DriverProvider)
    }
}

function Confirm-Yes {
    param([string]$Question)
    if ($Force) { Write-Log 'Подтверждение пропущено (-Force).'; return $true }
    try {
        $ans = Read-Host ($Question + ' Введите ДА для продолжения, любой другой ответ — отмена')
    } catch {
        Write-Log ('Не удалось запросить подтверждение (нет интерактивного ввода). Запустите с параметром -Force, если согласны.') 'ERROR'
        return $false
    }
    if ($null -eq $ans) { return $false }
    return ($ans.Trim() -match '^(да|д|yes|y)$')
}

function Test-FilesPresent {
    param($Cat)
    $ok = $true
    foreach ($p in @((Join-Path $FilesDir $SysFileName), (Join-Path $FilesDir $InfFileName), $Cat.Path)) {
        $exists = Test-Path -LiteralPath $p
        if (-not $exists) { $ok = $false }
    }
    return $ok
}

function Get-InfFacts {
    $infPath = Join-Path $FilesDir $InfFileName
    $res = [pscustomobject]@{ Exists = $false; DriverVer = ''; VerOk = $false; CatalogName = ''; CatalogOk = $false; Text = '' }
    if (-not (Test-Path -LiteralPath $infPath)) { return $res }
    $res.Exists = $true
    try { $res.Text = Get-Content -LiteralPath $infPath -Raw -ErrorAction Stop } catch { return $res }
    if ($res.Text -match '(?im)^\s*DriverVer\s*=\s*([^\r\n]+?)\s*$') { $res.DriverVer = $Matches[1].Trim() }
    $res.VerOk = ($res.DriverVer -eq $ExpectedInfDriverVer)
    if ($res.Text -match '(?im)^\s*CatalogFile\s*=\s*"?([^\r\n"]+?)"?\s*$') { $res.CatalogName = $Matches[1].Trim() }
    $res.CatalogOk = ($res.CatalogName -eq $DefaultCatalogName)
    return $res
}

# ------------------------------------------------------------------ чтение состояния (только чтение)
function Get-InstallState {
    $cat = Get-CatalogChoice
    $inf = Get-InfFacts
    $sysPath = Join-Path $FilesDir $SysFileName
    $sysSha = Get-Sha256 -Path $sysPath
    $catStatus = '<нет файла>'
    $catSigner = ''
    $catThumb = ''
    $catStatusMessage = ''
    if ($cat.Exists) {
        try {
            $as = Get-AuthenticodeSignature -LiteralPath $cat.Path
            $catStatus = [string]$as.Status
            $catStatusMessage = [string]$as.StatusMessage
            if ($null -ne $as.SignerCertificate) {
                $catSigner = [string]$as.SignerCertificate.Subject
                $catThumb = [string]$as.SignerCertificate.Thumbprint
            }
        } catch {
            $catStatus = ('<ошибка: ' + $_.Exception.Message + '>')
        }
    }
    $trusted = (($catStatus -eq 'Valid') -and ($catSigner -match 'Microsoft'))
    $adapter = Get-AdapterState
    $enum = Invoke-Native -FilePath 'pnputil.exe' -Arguments @('/enum-drivers')
    $allPkgs = @()
    if ($enum.ExitCode -eq 0) { $allPkgs = @(Get-DriverStorePackages -EnumLines $enum.Output) }
    $vendorPkgs = @($allPkgs | Where-Object { ($_.OriginalName -ieq $InfFileName) -and ($_.Version -ne $ExpectedDriverVersion) })
    $ourPkgs = @($allPkgs | Where-Object { ($_.OriginalName -ieq $InfFileName) -and ($_.Version -eq $ExpectedDriverVersion) })
    return [pscustomobject]@{
        IsAdmin      = (Test-IsAdmin)
        Is64Bit      = [Environment]::Is64BitOperatingSystem
        OsCaption    = ''
        SecureBoot   = (Get-SecureBootInfo)
        Cat          = $cat
        Inf          = $inf
        SysPath      = $sysPath
        SysExists    = (Test-Path -LiteralPath $sysPath)
        SysSha       = $sysSha
        CatStatus    = $catStatus
        CatStatusMessage = $catStatusMessage
        CatSigner    = $catSigner
        CatThumb     = $catThumb
        Trusted      = $trusted
        TestSignedByUs = (($catSigner -eq $CertSubject) -and ($catStatus -eq 'Valid'))
        Adapter      = $adapter
        EnumExit     = $enum.ExitCode
        OurPkgs      = $ourPkgs
        VendorPkgs   = $vendorPkgs
        PriorExists  = (Test-Path -LiteralPath $PriorStatePath)
        WorkExists   = (Test-Path -LiteralPath $WorkDir)
    }
}

function Show-StateSummary {
    param($S)
    Write-Log ("Права администратора : {0}" -f $(if ($S.IsAdmin) { 'да' } else { 'нет' }))
    Write-Log ("ОС x64               : {0}" -f $(if ($S.Is64Bit) { 'да' } else { 'НЕТ' }))
    Write-Log ("Файлы пакета         : sys={0}; inf={1}; cat '{2}'={3}" -f $S.SysExists, $S.Inf.Exists, $S.Cat.FileName, $S.Cat.Exists)
    if ($S.SysExists) {
        Write-Log ("sha256(sys)          : {0}" -f $S.SysSha)
        if ($S.SysSha -eq $ExpectedSysSha256) {
            Write-Log '                       совпадает с эталоном тестовой сборки (e539ccf5...b3b6d)'
        } else {
            Write-Log '                       НЕ совпадает с эталоном тестовой сборки (нормально, если пакет переподписан Microsoft)'
        }
    }
    Write-Log ("INF                  : DriverVer='{0}' (ожидается '{1}': {2}); CatalogFile='{3}' (ожидается '{4}': {5})" -f $S.Inf.DriverVer, $ExpectedInfDriverVer, $S.Inf.VerOk, $S.Inf.CatalogName, $DefaultCatalogName, $S.Inf.CatalogOk)
    Write-Log ("Каталог '{0}': Status={1}; Signer='{2}'" -f $S.Cat.FileName, $S.CatStatus, $S.CatSigner)
    if ($S.Trusted) {
        Write-Log 'Режим                : ДОВЕРЕННЫЙ (каталог подписан Microsoft) -> pnputil /add-driver /install, без тестового режима'
    } else {
        Write-Log 'Режим                : ТЕСТОВЫЙ (каталог не подписан Microsoft) -> нужен -AllowTestSigning, тестовый режим подписи и перезагрузка'
    }
    if (-not $S.Cat.NameMatchesInf) {
        Write-Log ("ВНИМАНИЕ: файл каталога '{0}' не совпадает с именем CatalogFile '{1}' из INF — при установке будет создана копия с правильным именем." -f $S.Cat.FileName, $S.Cat.InfName) 'WARN'
    }
    if ($S.SecureBoot.Present) {
        Write-Log ("Secure Boot          : {0}={1}" -f $S.SecureBoot.Name, $S.SecureBoot.Value)
    } else {
        Write-Log 'Secure Boot          : ключ UEFISecureBootEnabled/UEFISecureBoot не найден (считаем, что Secure Boot выключен)'
    }
    Show-AdapterState -Adapter $S.Adapter
    if ($S.VendorPkgs.Count -gt 0) {
        Write-Log ("В хранилище драйверов: пакет(ы) вендора usbwifi_ndis650.inf: {0}" -f (($S.VendorPkgs | ForEach-Object { $_.PublishedName + ' ' + $_.Version }) -join ', '))
    } else {
        Write-Log 'В хранилище драйверов: пакет вендора usbwifi_ndis650.inf не найден (или версия не распознана)'
    }
    if ($S.OurPkgs.Count -gt 0) {
        Write-Log ("В хранилище драйверов: НАШ пакет уже установлен: {0}" -f (($S.OurPkgs | ForEach-Object { $_.PublishedName + ' ' + $_.Version }) -join ', '))
    } else {
        Write-Log ("В хранилище драйверов: наш пакет ({0}) пока не установлен" -f $ExpectedDriverVersion)
    }
}

# ------------------------------------------------------------------ -WhatIf: только печать плана
function Show-Plan {
    param($S)
    Write-Log '==================== ПЛАН УСТАНОВКИ (-WhatIf). Ничего не выполняется. ===================='
    Write-Log ("Скрипт               : {0}" -f $PSCommandPath)
    Write-Log ("Параметры            : AllowTestSigning={0}; Force={1}" -f [bool]$AllowTestSigning, [bool]$Force)
    Write-Log ("Папка files\         : {0}" -f $FilesDir)
    Write-Log ("Каталог данных       : {0} (в -WhatIf не создаётся)" -f $DataDir)
    Show-StateSummary -S $S
    Write-Log ''
    if ($S.Trusted) {
        Write-Log 'Шаги (ДОВЕРЕННЫЙ РЕЖИМ):'
        Write-Log ("  1. Проверки: администратор; ОС x64; файлы files\; INF DriverVer={0}; каталог '{1}' при {2}" -f $ExpectedInfDriverVer, $S.Cat.FileName, $ExpectedDriverVersion)
        Write-Log ("  2. bcdedit/тестовый режим/сертификаты НЕ используются; sha256(sys) печатается и НЕ является условием успеха (Microsoft переподписывает файл)")
        Write-Log ("  3. pnputil /add-driver {0} /install" -f (Join-Path $FilesDir $InfFileName))
        Write-Log ("  4. проверка: пакет usbwifi_ndis650.inf {0} в pnputil /enum-drivers; версия драйвера устройства (если адаптер подключён) = {0}" -f $ExpectedDriverVersion)
        Write-Log '  5. итог, код выхода 0 (или 5 при ошибке установки)'
        return
    }
    if (-not $AllowTestSigning) {
        Write-Log 'Шаги (каталог НЕ подписан Microsoft, -AllowTestSigning НЕ указан):'
        Write-Log ("  1. Будет ОТКАЗ с кодом 2: установка недоверенного пакета без -AllowTestSigning запрещена.")
        Write-Log '  2. Чтобы поставить тестовую сборку: запустите с параметром -AllowTestSigning (перезагрузка, водяной знак тестового режима).'
        Write-Log '  3. Для обычной установки без тестового режима нужен пакет с каталогом, подписанным Microsoft (docs/02-podpis-MS-attestation.md).'
        return
    }
    Write-Log 'Шаги (ТЕСТОВЫЙ РЕЖИМ, -AllowTestSigning указан):'
    Write-Log ("  1. Проверки: администратор; ОС x64; Secure Boot выключен (иначе код 3); файлы files\; INF DriverVer={0}" -f $ExpectedInfDriverVer)
    Write-Log ("  2. sha256(sys) должен быть {0} (иначе код 2)" -f $ExpectedSysSha256)
    Write-Log '  3. Предупреждение о тестовом режиме (водяной знак, снижение защиты ядра) + подтверждение (обходится -Force)'
    Write-Log ("  4. Сертификат кода подписи '{0}' в Cert:\CurrentUser\My (создать или переиспользовать)" -f $CertSubject)
    Write-Log ("     открытая часть -> {0}; импорт в Cert:\LocalMachine\Root и Cert:\LocalMachine\TrustedPublisher" -f $CerPath)
    Write-Log ("  5. КОПИИ файлов в {0} подписываются signtool /fd sha256 (временный PFX удаляется; файлы в files\ не меняются)" -f $WorkDir)
    Write-Log '     повторный запуск переиспользует уже подписанные копии (без повторной подписи)'
    Write-Log ("  6. {0} сохраняется (если ещё нет): исходное testsigning, отпечаток сертификата, версия пакета" -f $PriorStatePath)
    Write-Log '  7. bcdedit /set testsigning on; если тестовый режим не активен в текущей загрузке -> "ТРЕБУЕТСЯ ПЕРЕЗАГРУЗКА", код 10 (этап 1/2)'
    Write-Log ("  8. (после перезагрузки, этап 2/2) pnputil /add-driver {0}\{1} /install" -f $WorkDir, $InfFileName)
    Write-Log ("  9. проверка: пакет usbwifi_ndis650.inf {0} в хранилище; версия драйвера устройства = {0}; итог, код 0 (или 5)" -f $ExpectedDriverVersion)
    if ($S.PriorExists) { Write-Log '  prior_state.json уже существует — исходное состояние будет сохранено без изменений.' }
}

function Show-WarningTestMode {
    Write-Log '==================== ВНИМАНИЕ: ТЕСТОВЫЙ РЕЖИМ ПОДПИСИ ===================='
    Write-Log 'Каталог пакета не подписан Microsoft, поэтому Windows не примет этот драйвер в обычном режиме.'
    Write-Log 'Продолжение означает:'
    Write-Log '  * будет включён тестовый режим подписи драйверов (bcdedit /set testsigning on) — потребуется перезагрузка;'
    Write-Log '  * на рабочем столе появится водяной знак «Тестовый режим», ядро перестанет проверять подписи драйверов (снижение защиты);'
    Write-Log '  * будет создан/использован самоподписанный сертификат CN=ZT9612 Test Patch и добавлен в доверенные корни и издатели;'
    Write-Log '  * подписываются только КОПИИ файлов в %ProgramData%\ZT9612-WPA2E\work\, исходные files\ не меняются;'
    Write-Log '  * если включён Secure Boot — тестовый режим недоступен (скрипт остановится с кодом 3).'
    Write-Log 'Откат: uninstall.cmd (Uninstall-ZT9612-WPA2E.ps1) + перезагрузка.'
    Write-Log '=========================================================================='
}

# ------------------------------------------------------------------ общий этап: pnputil + проверка
function Invoke-DriverInstall {
    param(
        [Parameter(Mandatory = $true)][string]$InfToInstall,
        [Parameter(Mandatory = $true)][string]$ModeLabel
    )
    Write-Log ("--- Установка драйвера ({0}): pnputil /add-driver {1} /install ---" -f $ModeLabel, $InfToInstall)
    $r = Invoke-Native -FilePath 'pnputil.exe' -Arguments @('/add-driver', $InfToInstall, '/install')
    foreach ($l in $r.Output) { Write-Log ("  pnputil: " + $l) }
    Write-Log ("pnputil /add-driver: код {0}" -f $r.ExitCode)
    if ($r.ExitCode -ne 0) {
        Write-Log ("ВНИМАНИЕ: pnputil вернул код {0} — проверяю по pnputil /enum-drivers, установился ли пакет." -f $r.ExitCode) 'WARN'
    }

    $enum = Invoke-Native -FilePath 'pnputil.exe' -Arguments @('/enum-drivers')
    $pkgs = @()
    if ($enum.ExitCode -eq 0) { $pkgs = @(Get-OurStorePackages -EnumLines $enum.Output) }
    if ($pkgs.Count -eq 0) {
        Write-Log ("ОШИБКА: пакет {0} версии {1} не найден в хранилище драйверов после установки." -f $InfFileName, $ExpectedDriverVersion) 'ERROR'
        Write-Log 'Код выхода: 5'
        return 5
    }
    foreach ($p in $pkgs) {
        Write-Log ("Пакет в хранилище драйверов: {0} (исходное имя {1}, версия {2})" -f $p.PublishedName, $InfFileName, $ExpectedDriverVersion)
    }

    $adapter = Get-AdapterState
    Show-AdapterState -Adapter $adapter
    $badDevices = @()
    if ($adapter.ApiAvailable -and ($adapter.Devices.Count -gt 0)) {
        foreach ($d in $adapter.Devices) {
            if ($d.DriverVersion -eq $ExpectedDriverVersion) {
                Write-Log ("Устройство {0}: драйвер обновлён до версии {1} (Status={2}; InfPath={3})" -f $d.InstanceId, $d.DriverVersion, $d.Status, $d.DriverInf)
            } else {
                Write-Log ("Устройство {0}: версия драйвера '{1}', ожидается {2} — переподключите адаптер или перезагрузите ПК и проверьте снова." -f $d.InstanceId, $d.DriverVersion, $ExpectedDriverVersion) 'WARN'
                $badDevices += $d
            }
        }
    } else {
        Write-Log 'Адаптер ZT9612 не подключён — пакет подготовлен в хранилище драйверов и будет применён при подключении адаптера.' 'WARN'
    }

    Write-Log '==================== ИТОГ ===================='
    Write-Log ("Режим            : {0}" -f $ModeLabel)
    Write-Log ("Пакет драйвера   : {0} {1} -> {2}" -f $InfFileName, $ExpectedDriverVersion, (($pkgs | ForEach-Object { $_.PublishedName }) -join ', '))
    if ($script:LogFile) { Write-Log ("Журнал           : {0}" -f $script:LogFile) }
    if ($badDevices.Count -gt 0) {
        Write-Log ("Устройство(а) ещё не на версии {0}: переподключите адаптер (или перезагрузите ПК) и запустите скрипт ещё раз — он только проверит состояние." -f $ExpectedDriverVersion) 'ERROR'
        Write-Log 'Код выхода: 5'
        return 5
    }
    Write-Log 'Проверьте подключение к сети WPA2-Enterprise (802.1X) и к обычной сети WPA2-Personal.'
    Write-Log 'ГОТОВО: УСТАНОВКА ЗАВЕРШЕНА. Код выхода: 0'
    return 0
}

# ------------------------------------------------------------------ доверенный режим
function Invoke-TrustedMode {
    param($S)
    Write-Log '==================== ДОВЕРЕННЫЙ РЕЖИМ (каталог подписан Microsoft) ===================='
    Write-Log ("Каталог '{0}': Status={1}; Signer='{2}'" -f $S.Cat.FileName, $S.CatStatus, $S.CatSigner)
    Write-Log ("sha256(sys) = {0} (для справки; в доверенном режиме НЕ проверяется — Microsoft переподписывает файл)" -f $S.SysSha)
    Write-Log 'bcdedit, тестовый режим подписи и сертификаты в этом режиме не используются.'

    $infPath = Join-Path $FilesDir $InfFileName
    if (-not $S.Cat.NameMatchesInf) {
        # Имя файла каталога не совпадает с CatalogFile из INF — готовим копию с правильным именем.
        $stage = Join-Path $DataDir 'stage'
        Write-Log ("Каталог '{0}' не совпадает с CatalogFile '{1}' — готовлю копию пакета в {2}" -f $S.Cat.FileName, $S.Cat.InfName, $stage) 'WARN'
        if (-not (Test-Path -LiteralPath $stage)) { New-Item -ItemType Directory -Path $stage -Force | Out-Null }
        Copy-Item -LiteralPath (Join-Path $FilesDir $InfFileName) -Destination (Join-Path $stage $InfFileName) -Force
        Copy-Item -LiteralPath $S.SysPath -Destination (Join-Path $stage $SysFileName) -Force
        Copy-Item -LiteralPath $S.Cat.Path -Destination (Join-Path $stage $S.Cat.InfName) -Force
        $infPath = Join-Path $stage $InfFileName
    }
    return (Invoke-DriverInstall -InfToInstall $infPath -ModeLabel 'доверенный (Microsoft)')
}

# ------------------------------------------------------------------ тестовый режим
function Invoke-TestSigningPrep {
    param($S)

    # --- [1/5] сертификат ---------------------------------------------------
    Write-Log '--- [1/5] Сертификат тестовой подписи ---'
    $existing = Get-OurCurrentUserCert
    if ($null -eq $existing) {
        try {
            Write-Log ("Создаю самоподписанный сертификат кода подписи: Subject='{0}', FriendlyName='{1}', KeyUsage=DigitalSignature, Cert:\CurrentUser\My ..." -f $CertSubject, $CertFriendlyName)
            $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $CertSubject -FriendlyName $CertFriendlyName -KeyUsage DigitalSignature -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddYears(2)
        } catch {
            Write-Log ("ОШИБКА: не удалось создать сертификат: " + $_.Exception.Message) 'ERROR'
            return [pscustomobject]@{ ExitCode = 4; Thumbprint = '' }
        }
    } else {
        $cert = $existing
        Write-Log ("Переиспользую существующий сертификат: Subject='{0}', thumbprint={1}, notAfter={2}" -f $cert.Subject, $cert.Thumbprint, $cert.NotAfter)
    }
    $thumb = [string]$cert.Thumbprint
    Write-Log ("Отпечаток (thumbprint) сертификата: {0}" -f $thumb)
    if (-not (Test-Path -LiteralPath $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }
    try {
        [System.IO.File]::WriteAllBytes($CerPath, $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
        Write-Log ("Открытая часть сертификата сохранена: {0}" -f $CerPath)
    } catch {
        Write-Log ("ОШИБКА: не удалось экспортировать .cer в {0}: {1}" -f $CerPath, $_.Exception.Message) 'ERROR'
        return [pscustomobject]@{ ExitCode = 4; Thumbprint = $thumb }
    }

    # --- [2/5] доверие ------------------------------------------------------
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
                return [pscustomobject]@{ ExitCode = 4; Thumbprint = $thumb }
            }
        }
    } catch {
        Write-Log ("ОШИБКА: не удалось открыть {0}: {1}" -f $CerPath, $_.Exception.Message) 'ERROR'
        return [pscustomobject]@{ ExitCode = 4; Thumbprint = $thumb }
    }

    # --- [3/5] подпись копий в %ProgramData%\ZT9612-WPA2E\work\ ------------
    Write-Log '--- [3/5] Подпись копий файлов (signtool sign /fd sha256, без метки времени) ---'
    if (-not (Test-Path -LiteralPath $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }
    $workInf = Join-Path $WorkDir $InfFileName
    $workSys = Join-Path $WorkDir $SysFileName
    $workCat = Join-Path $WorkDir $S.Cat.InfName

    # inf: всегда свежая копия из files\
    Copy-Item -LiteralPath (Join-Path $FilesDir $InfFileName) -Destination $workInf -Force
    Write-Log ("Копия INF: {0}" -f $workInf)

    $signtool = $null
    # sys: переиспользуем, если уже подписан нашим сертификатом
    $sysNeedSign = $true
    if (Test-Path -LiteralPath $workSys) {
        try {
            $as = Get-AuthenticodeSignature -LiteralPath $workSys
            if (($null -ne $as.SignerCertificate) -and ($as.SignerCertificate.Thumbprint -eq $thumb) -and ([string]$as.Status -eq 'Valid')) {
                $sysNeedSign = $false
                Write-Log ("{0}: уже подписан нашим сертификатом ({1}) — переиспользую, повторная подпись не требуется." -f $SysFileName, $thumb)
            }
        } catch { }
    }
    $catNeedSign = $true
    if (Test-Path -LiteralPath $workCat) {
        try {
            $as = Get-AuthenticodeSignature -LiteralPath $workCat
            if (($null -ne $as.SignerCertificate) -and ($as.SignerCertificate.Thumbprint -eq $thumb) -and ([string]$as.Status -eq 'Valid')) {
                $catNeedSign = $false
                Write-Log ("{0}: уже подписан нашим сертификатом ({1}) — переиспользую, повторная подпись не требуется." -f $S.Cat.InfName, $thumb)
            }
        } catch { }
    }

    if ($sysNeedSign -or $catNeedSign) {
        $signtool = Find-Signtool
        if ($null -eq $signtool) {
            Write-Log 'ОШИБКА: signtool.exe не найден (искали в Windows Kits\10\bin\*\x64 и в PATH). Для тестового режима нужен Windows SDK.' 'ERROR'
            return [pscustomobject]@{ ExitCode = 4; Thumbprint = $thumb }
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
            if ($sysNeedSign) {
                Copy-Item -LiteralPath $S.SysPath -Destination $workSys -Force
                Write-Log ("Подписываю {0} ..." -f $SysFileName)
                $r = Invoke-Native -FilePath $signtool -Arguments @('sign', '/fd', 'sha256', '/f', $pfxPath, '/p', $pfxPassword, '/d', 'ZT9612 WPA2-Enterprise test patch', $workSys)
                foreach ($l in $r.Output) { Write-Log ("  signtool: " + $l) }
                if ($r.ExitCode -ne 0) {
                    Write-Log ("ОШИБКА: signtool sign {0} вернул код {1}" -f $SysFileName, $r.ExitCode) 'ERROR'
                    return [pscustomobject]@{ ExitCode = 4; Thumbprint = $thumb }
                }
            }
            if ($catNeedSign) {
                Copy-Item -LiteralPath $S.Cat.Path -Destination $workCat -Force
                Write-Log ("Подписываю {0} ..." -f $S.Cat.InfName)
                $r = Invoke-Native -FilePath $signtool -Arguments @('sign', '/fd', 'sha256', '/f', $pfxPath, '/p', $pfxPassword, '/d', 'ZT9612 WPA2-Enterprise test patch', $workCat)
                foreach ($l in $r.Output) { Write-Log ("  signtool: " + $l) }
                if ($r.ExitCode -ne 0) {
                    Write-Log ("ОШИБКА: signtool sign {0} вернул код {1}" -f $S.Cat.InfName, $r.ExitCode) 'ERROR'
                    return [pscustomobject]@{ ExitCode = 4; Thumbprint = $thumb }
                }
            }
        } finally {
            if (Test-Path -LiteralPath $pfxPath) { Remove-Item -LiteralPath $pfxPath -Force -ErrorAction SilentlyContinue }
            Write-Log 'Временный PFX удалён.'
        }
    } else {
        $signtool = Find-Signtool
    }

    # --- проверка подписей --------------------------------------------------
    if ($null -ne $signtool) {
        Write-Log 'Проверка подписей: signtool verify /pa /v'
        $verifyFailed = $false
        foreach ($t in @($workCat, $workSys)) {
            $leaf = Split-Path -Leaf $t
            $r = Invoke-Native -FilePath $signtool -Arguments @('verify', '/pa', '/v', $t)
            foreach ($l in $r.Output) { Write-Log ("  verify[{0}]: {1}" -f $leaf, $l) }
            if ($r.ExitCode -ne 0) {
                if ($leaf -eq $S.Cat.InfName) {
                    Write-Log ("ОШИБКА: signtool verify /pa каталога {0} не прошёл (код {1})." -f $leaf, $r.ExitCode) 'ERROR'
                    $verifyFailed = $true
                } else {
                    Write-Log ("ВНИМАНИЕ: signtool verify /pa для {0} не прошёл (код {1}); для установки драйвера используется каталог." -f $leaf, $r.ExitCode) 'WARN'
                }
            } else {
                Write-Log ("Проверка подписи {0} (verify /pa): OK" -f $leaf)
            }
        }
        if ($verifyFailed) { return [pscustomobject]@{ ExitCode = 4; Thumbprint = $thumb } }
    } else {
        Write-Log 'ВНИМАНИЕ: signtool не найден — проверка подписей через signtool verify /pa не выполнялась; проверяю через Get-AuthenticodeSignature.' 'WARN'
        $as = Get-AuthenticodeSignature -LiteralPath $workCat
        if ([string]$as.Status -ne 'Valid') {
            Write-Log ("ОШИБКА: подпись каталога {0} недействительна (Status={1})." -f $workCat, [string]$as.Status) 'ERROR'
            return [pscustomobject]@{ ExitCode = 4; Thumbprint = $thumb }
        }
        Write-Log 'Get-AuthenticodeSignature каталога в work\: Valid.'
    }
    return [pscustomobject]@{ ExitCode = 0; Thumbprint = $thumb }
}

function Write-PriorState {
    param([string]$Thumbprint, $TestSignBefore)
    if (Test-Path -LiteralPath $PriorStatePath) {
        Write-Log ("Файл {0} уже существует — сохраняю самое первое состояние без изменений." -f $PriorStatePath)
        return
    }
    $bcd = Get-TestsigningStored
    $ciHex = $null
    if ($null -ne $TestSignBefore.Options) { $ciHex = ('0x{0:X}' -f [uint32]$TestSignBefore.Options) }
    $priorObj = [ordered]@{
        captured_at                    = (Get-Date).ToString('o')
        computer                       = $env:COMPUTERNAME
        user                           = $env:USERNAME
        mode                           = 'test'
        package_inf                    = $InfFileName
        package_version                = $ExpectedDriverVersion
        package_catalog                = $DefaultCatalogName
        sys_sha256                     = $ExpectedSysSha256
        cert_subject                   = $CertSubject
        cert_thumbprint                = $Thumbprint
        work_dir                       = $WorkDir
        secure_boot_registry_name      = ''
        secure_boot_value              = $null
        testsigning_prior_bcdedit      = $bcd.Value
        testsigning_active_before      = $TestSignBefore.Active
        code_integrity_options         = $ciHex
        bcdedit_current_raw            = $bcd.Raw
    }
    try {
        $json = $priorObj | ConvertTo-Json -Depth 5
        [System.IO.File]::WriteAllText($PriorStatePath, $json, (New-Object System.Text.UTF8Encoding($false)))
        Write-Log ("Состояние ДО установки сохранено: {0} (testsigning сохранённое={1}, активно в загрузке={2})" -f $PriorStatePath, $bcd.Value, $TestSignBefore.Active)
    } catch {
        Write-Log ("Не удалось записать {0}: {1}" -f $PriorStatePath, $_.Exception.Message) 'WARN'
    }
}

function Invoke-TestMode {
    param($S)
    Write-Log '==================== ТЕСТОВЫЙ РЕЖИМ (-AllowTestSigning) ===================='

    # 1) sha256(sys) — только для эталонной тестовой сборки
    if ($S.SysSha -ne $ExpectedSysSha256) {
        Write-Log ("ОШИБКА: sha256 {0} = '{1}', ожидается {2}." -f $S.SysFileName, $S.SysSha, $ExpectedSysSha256) 'ERROR'
        Write-Log 'Тестовая подпись разрешена только для эталонной тестовой сборки (файл повреждён или заменён). Код выхода: 2'
        return 2
    }
    Write-Log ("sha256(sys) = {0} — совпадает с эталоном тестовой сборки." -f $S.SysSha)

    # 2) Secure Boot
    if ($S.SecureBoot.Present -and ($S.SecureBoot.Value -eq 1)) {
        Write-Log ("ОШИБКА: Secure Boot включён ({0}=1). Тестовый режим подписи при Secure Boot недоступен." -f $S.SecureBoot.Name) 'ERROR'
        Write-Log 'Отключите Secure Boot в настройках UEFI/BIOS, перезагрузитесь и повторите запуск. Код выхода: 3'
        return 3
    }

    # 3) предупреждение и подтверждение
    Show-WarningTestMode
    if (-not (Confirm-Yes -Question 'Продолжить установку в тестовом режиме?')) {
        Write-Log 'ОТМЕНЕНО ПОЛЬЗОВАТЕЛЕМ: изменения не вносились. Код выхода: 2'
        return 2
    }

    $tsBefore = Get-TestSigningActive

    # 4) сертификат + доверие + подпись копий
    $prep = Invoke-TestSigningPrep -S $S
    if ($prep.ExitCode -ne 0) {
        Write-Log ("ОШИБКА этапа подготовки подписи, код {0}." -f $prep.ExitCode) 'ERROR'
        return $prep.ExitCode
    }
    $thumb = $prep.Thumbprint

    # 5) prior_state.json
    Write-Log '--- [4/5] Сохранение исходного состояния и тестовый режим подписи ---'
    Write-PriorState -Thumbprint $thumb -TestSignBefore $tsBefore

    # 6) bcdedit testsigning on
    $r = Invoke-Native -FilePath 'bcdedit.exe' -Arguments @('/set', 'testsigning', 'on')
    foreach ($l in $r.Output) { Write-Log ("  bcdedit: " + $l) }
    if ($r.ExitCode -ne 0) {
        Write-Log ("ОШИБКА: bcdedit /set testsigning on вернул код {0}" -f $r.ExitCode) 'ERROR'
        return 4
    }
    $tsAfter = Get-TestSigningActive
    if ($null -ne $tsAfter.Options) {
        Write-Log ("testsigning активен в текущей загрузке: {0} (источник {1}, CodeIntegrityOptions=0x{2:X})" -f $tsAfter.Active, $tsAfter.Source, [uint32]$tsAfter.Options)
    } else {
        Write-Log ("testsigning активен в текущей загрузке: {0} (источник {1})" -f $tsAfter.Active, $tsAfter.Source)
    }
    if (-not ($tsAfter.Active -eq $true)) {
        Write-Log 'ЭТАП 1/2 ЗАВЕРШЁН: сертификат создан и добавлен в доверенные, копии файлов подписаны, testsigning включён в конфигурацию загрузки.'
        Write-Log 'ТРЕБУЕТСЯ ПЕРЕЗАГРУЗКА: тестовый режим подписи ещё не активен в текущей загрузке.'
        Write-Log 'После перезагрузки запустите install.cmd (или этот скрипт с теми же параметрами) ещё раз — он выполнит установку драйвера (этап 2/2).'
        Write-Log 'Код выхода: 10 (требуется перезагрузка)'
        return 10
    }

    # 7) установка из work\
    Write-Log '--- [5/5] Установка драйвера из подписанной копии ---'
    $workInf = Join-Path $WorkDir $InfFileName
    return (Invoke-DriverInstall -InfToInstall $workInf -ModeLabel 'тестовый (самоподписанный сертификат)')
}

# ================================================================== НАЧАЛО
Write-Log ('=' * 78)
Write-Log ("Install-ZT9612-WPA2E.ps1  WhatIf={0} AllowTestSigning={1} Force={2}" -f [bool]$WhatIf, [bool]$AllowTestSigning, [bool]$Force)
Write-Log ("Хост: {0} / {1}   PowerShell {2} ({3})" -f $env:COMPUTERNAME, $env:USERNAME, $PSVersionTable.PSVersion.ToString(), $PSVersionTable.PSEdition)
Write-Log ("ОС x64: {0}; папка скрипта: {1}" -f [Environment]::Is64BitOperatingSystem, $ScriptDir)

if ($Rollback) {
    Write-Log 'ОШИБКА: параметр -Rollback этим скриптом не поддерживается. Для удаления запустите uninstall.cmd (Uninstall-ZT9612-WPA2E.ps1). Код выхода: 2' 'ERROR'
    exit 2
}

if ($WhatIf) {
    $state = Get-InstallState
    Show-Plan -S $state
    Write-Log 'РЕЖИМ -WhatIf: никаких изменений не внесено. Код выхода: 0'
    exit 0
}

# --- реальный запуск: проверки предпосылок (без записи на диск до проверки админа) -------
$isAdmin = Test-IsAdmin
if (-not $isAdmin) {
    Write-Log 'ОШИБКА: требуются права администратора. Нажмите правой кнопкой на install.cmd -> «Запуск от имени администратора» (или запустите PowerShell от имени администратора) и повторите. Код выхода: 2' 'ERROR'
    exit 2
}

Enable-FileLog -Path $LogFilePath
Write-Log ("Журнал: {0}" -f $script:LogFile)

if (-not [Environment]::Is64BitOperatingSystem) {
    Write-Log 'ОШИБКА: этот пакет предназначен только для 64-разрядной Windows 10/11 (x64). Код выхода: 3' 'ERROR'
    exit 3
}

$state = Get-InstallState
Show-StateSummary -S $state

if (-not (Test-FilesPresent -Cat $state.Cat)) {
    Write-Log ("ОШИБКА: в папке {0} нет файлов пакета (нужны {1}, {2} и каталог '{3}'; распакуйте архив целиком, не меняя структуру папок)." -f $FilesDir, $SysFileName, $InfFileName, $state.Cat.FileName) 'ERROR'
    Write-Log 'Код выхода: 2'
    exit 2
}
if (-not ($state.Inf.VerOk -and $state.Inf.CatalogOk)) {
    Write-Log ("ОШИБКА: {0} не соответствует ожидаемому пакету (DriverVer='{1}', ожидается '{2}'; CatalogFile='{3}', ожидается '{4}')." -f $InfFileName, $state.Inf.DriverVer, $ExpectedInfDriverVer, $state.Inf.CatalogName, $DefaultCatalogName) 'ERROR'
    Write-Log 'Код выхода: 2'
    exit 2
}

if ($state.Trusted) {
    $rc = Invoke-TrustedMode -S $state
    exit $rc
}

# --- каталог не подписан Microsoft ------------------------------------------------------
Write-Log 'Каталог пакета НЕ подписан Microsoft — обычная установка невозможна.' 'WARN'
if (-not $AllowTestSigning) {
    Write-Log ("Статус подписи каталога '{0}': {1}; подписант: '{2}'." -f $state.Cat.FileName, $state.CatStatus, $state.CatSigner)
    Write-Log 'ОШИБКА: установка недоверенного пакета без явного разрешения запрещена.' 'ERROR'
    Write-Log 'Что делать:'
    Write-Log '  * Если у вас пакет с аттестационной подписью Microsoft (каталог подписан Microsoft) — проверьте, что распакованы все файлы, и запустите снова.'
    Write-Log '  * Если вы сознательно ставите тестовую сборку (до аттестации Microsoft): запустите с параметром -AllowTestSigning, например:'
    Write-Log '        install.cmd -AllowTestSigning'
    Write-Log '    Потребуется перезагрузка; будет включён тестовый режим подписи (водяной знак, снижение защиты ядра).'
    Write-Log '  * Подробности: README-RU.txt и docs/02-podpis-MS-attestation.md.'
    Write-Log 'Код выхода: 2'
    exit 2
}

$rc = Invoke-TestMode -S $state
exit $rc
