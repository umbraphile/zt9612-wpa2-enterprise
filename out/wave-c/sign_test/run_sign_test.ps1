#requires -Version 5.1
# WAVE C worker self-test: generate catalog + sign + verify on COPIES in out\wave-c\sign_test\
# Uses a CurrentUser test certificate ONLY. No LocalMachine store, no bcdedit, no pnputil, no dist\ changes.
$ErrorActionPreference = 'Stop'
$Root = 'C:\Users\osakadrift\wifi6-re'
$St   = Join-Path $Root 'out\wave-c\sign_test'
$Dist = Join-Path $Root 'dist'
New-Item -ItemType Directory -Path $St -Force | Out-Null

"== copy dist -> sign_test =="
Copy-Item -LiteralPath (Join-Path $Dist 'usbwifi_ndis650.sys') -Destination (Join-Path $St 'usbwifi_ndis650.sys') -Force
Copy-Item -LiteralPath (Join-Path $Dist 'usbwifi_ndis650.inf') -Destination (Join-Path $St 'usbwifi_ndis650.inf') -Force
Copy-Item -LiteralPath (Join-Path $Dist 'usbwifi_ndis650_patched.cat') -Destination (Join-Path $St 'usbwifi_ndis650_patched.cat') -Force
Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $St 'usbwifi_ndis650.sys') | ForEach-Object { "copy sys sha256: " + $_.Hash.ToLower() }

"== makecat on the copies =="
$makecat = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\makecat.exe'
$cdf = Join-Path $St 'sign_test.cdf'
$cdfText = @"
; sign_test cdf (copies only)
[CatalogHeader]
Name=sign_test.cat
ResultDir=.
CatalogVersion=2
HashAlgorithms=SHA256
PublicVersion=0.1
EncodingType=0x00010001
CATATTR1=0x10010001:OSAttr:2:10.0

[CatalogFiles]
<HASH>usbwifi_ndis650.inf=usbwifi_ndis650.inf
<HASH>usbwifi_ndis650.infATTR1=0x11010001:File:usbwifi_ndis650.inf
<HASH>usbwifi_ndis650.sys=usbwifi_ndis650.sys
<HASH>usbwifi_ndis650.sysATTR1=0x11010001:File:usbwifi_ndis650.sys
"@
[System.IO.File]::WriteAllText($cdf, $cdfText, (New-Object System.Text.ASCIIEncoding))
$ErrorActionPreference = 'Continue'
Push-Location $St
try {
    & $makecat -v 'sign_test.cdf' 2>&1 | ForEach-Object { "makecat: " + $_ }
    "makecat exit: $LASTEXITCODE"
} finally { Pop-Location }
$ErrorActionPreference = 'Stop'
Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $St 'sign_test.cat') | ForEach-Object { "copy cat sha256: " + $_.Hash.ToLower() }

"== CurrentUser test cert =="
$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq 'CN=ZT9612 Test Patch' -and $_.HasPrivateKey } | Sort-Object NotAfter -Descending | Select-Object -First 1
if ($null -eq $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=ZT9612 Test Patch' -FriendlyName 'ZT9612-Test-Patch' -KeyUsage DigitalSignature -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddYears(1)
    "created new cert"
} else { "reused existing cert" }
"cert subject : " + $cert.Subject
"cert thumb   : " + $cert.Thumbprint
"cert EKU     : " + (($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' }).Format($false))
"cert FriendlyName: " + $cert.FriendlyName

$cerPath = Join-Path $St 'ZT9612-Test-Patch.cer'
[System.IO.File]::WriteAllBytes($cerPath, $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
"cer exported : $cerPath"

$pfxPath = Join-Path ([System.IO.Path]::GetTempPath()) ('zt9612_signtest_' + [guid]::NewGuid().ToString('N') + '.pfx')
$pw = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$sec = ConvertTo-SecureString -String $pw -AsPlainText -Force
Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $sec -Force | Out-Null
"pfx created (random password, not printed): $pfxPath"

$signtool = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
$sysCopy = Join-Path $St 'usbwifi_ndis650.sys'
$catCopy = Join-Path $St 'sign_test.cat'
$ErrorActionPreference = 'Continue'
try {
    "== signtool sign sys copy =="
    & $signtool sign /fd sha256 /f $pfxPath /p $pw /d 'ZT9612 WPA2-Enterprise test patch' $sysCopy 2>&1 | ForEach-Object { "signtool: " + $_ }
    "signtool sign sys exit: $LASTEXITCODE"
    "== signtool sign cat copy =="
    & $signtool sign /fd sha256 /f $pfxPath /p $pw /d 'ZT9612 WPA2-Enterprise test patch (catalog)' $catCopy 2>&1 | ForEach-Object { "signtool: " + $_ }
    "signtool sign cat exit: $LASTEXITCODE"
    "== signtool verify /pa /v sys copy (no trust anchor installed -> expected chain error) =="
    & $signtool verify /pa /v $sysCopy 2>&1 | ForEach-Object { "verify-sys: " + $_ }
    "signtool verify sys exit: $LASTEXITCODE"
    "== signtool verify /pa /v cat copy =="
    & $signtool verify /pa /v $catCopy 2>&1 | ForEach-Object { "verify-cat: " + $_ }
    "signtool verify cat exit: $LASTEXITCODE"
} finally {
    $ErrorActionPreference = 'Stop'
    if (Test-Path -LiteralPath $pfxPath) { Remove-Item -LiteralPath $pfxPath -Force }
    "pfx deleted: $(-not (Test-Path -LiteralPath $pfxPath))"
}
"== cert left in CurrentUser\My for crypto check; will be removed after verification =="
