$OutputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$dir = "C:\Users\osakadrift\wifi6-re\out\wave-b"
$iface = "Беспроводная сеть 2"

function Save($name, $text) {
    $p = Join-Path $dir $name
    [System.IO.File]::WriteAllText($p, $text, (New-Object System.Text.UTF8Encoding($false)))
}

$t = netsh wlan show interfaces | Out-String
Save "01_interfaces_before.txt" $t

$t = netsh wlan show networks interface="$iface" | Out-String
Save "02_networks_on_ztop.txt" $t

$t = netsh wlan connect name="IKBFU-WiFi" ssid="IKBFU-WiFi" interface="$iface" | Out-String
Save "03_connect_cmd.txt" $t

Start-Sleep -Seconds 12
$t = netsh wlan show interfaces | Out-String
Save "04_interfaces_after12s.txt" $t

Start-Sleep -Seconds 12
$t = netsh wlan show interfaces | Out-String
Save "05_interfaces_after24s.txt" $t

$t = netsh wlan show interfaces | Select-String -Pattern "Беспроводная сеть 2" -Context 0,14 | Out-String
Write-Output $t
