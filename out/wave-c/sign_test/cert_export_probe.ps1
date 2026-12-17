$ErrorActionPreference = 'Stop'
"PS $($PSVersionTable.PSVersion) probe start"
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=ZT9612 Test Patch' -FriendlyName 'ZT9612-Test-Patch' -KeyUsage DigitalSignature -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddYears(2)
"created: " + $cert.Thumbprint + " notAfter=" + $cert.NotAfter
$pfx1 = Join-Path $env:TEMP ('probe1_' + [guid]::NewGuid().ToString('N') + '.pfx')
$pfx2 = Join-Path $env:TEMP ('probe2_' + [guid]::NewGuid().ToString('N') + '.pfx')
$pw = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$sec = ConvertTo-SecureString -String $pw -AsPlainText -Force
Export-PfxCertificate -Cert $cert -FilePath $pfx1 -Password $sec -Force | Out-Null
"Export-PfxCertificate ok, size=" + (Get-Item $pfx1).Length
[System.IO.File]::WriteAllBytes($pfx2, $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $pw))
".NET Export(Pfx, pwd) ok, size=" + (Get-Item $pfx2).Length
$cer = Join-Path $env:TEMP ('probe_' + [guid]::NewGuid().ToString('N') + '.cer')
[System.IO.File]::WriteAllBytes($cer, $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
".NET Export(Cert) ok, size=" + (Get-Item $cer).Length
Remove-Item -LiteralPath $pfx1, $pfx2, $cer -Force
Remove-Item -LiteralPath ("Cert:\CurrentUser\My\" + $cert.Thumbprint) -Force
"cert removed: " + (-not (Test-Path -LiteralPath ("Cert:\CurrentUser\My\" + $cert.Thumbprint)))
# exit inside try/finally
try { exit 3 } finally { "finally ran (exit inside try)" }
