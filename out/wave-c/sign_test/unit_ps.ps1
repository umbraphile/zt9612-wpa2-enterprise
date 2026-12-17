# Unit checks of sign_install.ps1 helper functions (non-elevated, read-only).
$ErrorActionPreference = 'Stop'
$env:ZT9612_FUNCTIONS_ONLY = '1'
. 'C:\Users\osakadrift\wifi6-re\tools\sign_install.ps1'
"dot-sourced functions from: $ScriptDir"
"--- Get-SecureBootInfo ---"
$sb = Get-SecureBootInfo
"Present=$($sb.Present) Name=$($sb.Name) Value=$($sb.Value)"
"--- Get-TestSigningActive ---"
$ts = Get-TestSigningActive
"Active=$($ts.Active) Source=$($ts.Source) Options=$($ts.Options)"
"--- Find-Signtool ---"
"signtool=$(Find-Signtool)"
"--- Get-OurCurrentUserCert ---"
$c = Get-OurCurrentUserCert
"certPresent=$($null -ne $c) $(if ($c) { $c.Thumbprint } else { '' })"
"--- Get-TestsigningStored (non-elevated bcdedit) ---"
$bcd = Get-TestsigningStored
"Ok=$($bcd.Ok) Value=$($bcd.Value) RawLen=$($bcd.Raw.Length)"
"--- Get-OurDriverStorePackages on REAL pnputil /enum-drivers output ---"
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$real = @(& pnputil.exe /enum-drivers 2>&1 | ForEach-Object { [string]$_ })
$ErrorActionPreference = $prev
"real enum lines: $($real.Count)"
$realPkgs = @(Get-OurDriverStorePackages -EnumLines $real)
"matched OUR packages in real store (expect 0): $($realPkgs.Count)"
$vendor = @($real | Select-String -Pattern 'oem150.inf' -Context 0,6)
"vendor block oem150 present in output: $(@($real | Where-Object { $_ -match 'oem150\.inf' }).Count -gt 0)"
"vendor block contains 22.52.6.815: $(@($real | Where-Object { $_ -match '22\.52\.6\.815' }).Count -gt 0)"
"--- synthetic block for OUR package (oem999.inf, usbwifi_ndis650.inf, 22.52.6.816) ---"
$fake = @(
  'Published Name:     oem999.inf',
  'Original Name:      usbwifi_ndis650.inf',
  'Provider Name:      ZTOP Microelectronics Corporation',
  'Class Name:         Net',
  'Class GUID:         {4d36e972-e325-11ce-bfc1-08002be10318}',
  'Driver Version:     12/17/2026 22.52.6.816',
  'Signer Name:        ZT9612 Test Patch',
  '',
  'Published Name:     oem150.inf',
  'Original Name:      usbwifi_ndis650.inf',
  'Provider Name:      ZTOP Microelectronics Corporation',
  'Class Name:         Net',
  'Class GUID:         {4d36e972-e325-11ce-bfc1-08002be10318}',
  'Driver Version:     06/11/2026 22.52.6.815',
  'Signer Name:        Microsoft Windows Hardware Compatibility Publisher',
  '',
  'Published Name:     oem77.inf',
  'Original Name:      someother.inf',
  'Driver Version:     12/17/2026 22.52.6.816',
  ''
)
$fakePkgs = @(Get-OurDriverStorePackages -EnumLines $fake)
"synthetic matched (expect 1): $($fakePkgs.Count) -> $(($fakePkgs | ForEach-Object { $_.PublishedName }) -join ',')"
$guard = @($fakePkgs | Where-Object { $_.PublishedName -match '^oem\d+\.inf$' })
"guard ^oem\d+\.inf$ passes: $($guard.Count -eq $fakePkgs.Count)"
