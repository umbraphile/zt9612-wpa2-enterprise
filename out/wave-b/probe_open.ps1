[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$dir = "C:\Users\osakadrift\wifi6-re\out\wave-b"
$iface = "Беспроводная сеть 2"
function Save($name, $text) { [System.IO.File]::WriteAllText((Join-Path $dir $name), $text, (New-Object System.Text.UTF8Encoding($false))) }

$xml = @'
<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>IKBFU-Free</name>
  <SSIDConfig><SSID><name>IKBFU-Free</name></SSID></SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>manual</connectionMode>
  <MSM><security><authEncryption>
    <authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX>
  </authEncryption></security></MSM>
</WLANProfile>
'@
$p = Join-Path $dir "profiles\IKBFU-Free.xml"
[System.IO.File]::WriteAllText($p, $xml, (New-Object System.Text.UTF8Encoding($false)))

Save "20_open_add_profile.txt" (netsh wlan add profile filename=$p interface="$iface" user=current | Out-String)
$t0 = Get-Date
Save "21_open_connect_cmd.txt" (netsh wlan connect name="IKBFU-Free" ssid="IKBFU-Free" interface="$iface" | Out-String)
foreach ($i in 1..6) {
    Start-Sleep -Seconds 5
    $s = netsh wlan interface show interface name="$iface" | Out-String
    Save ("22_open_state_{0}x5s.txt" -f $i) $s
}
Start-Sleep -Seconds 5
Save "23_open_interfaces.txt" (netsh wlan show interfaces | Out-String)
try {
    $ev = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WLAN-AutoConfig/Operational'; StartTime=$t0.AddSeconds(-5)} -ErrorAction Stop |
        Select-Object TimeCreated, Id, LevelDisplayName, Message | Format-List | Out-String -Width 220
    Save "24_open_events.txt" $ev
} catch { Save "24_open_events.txt" ("ERR: " + $_.Exception.Message) }
# leave the open network
netsh wlan disconnect interface="$iface" | Out-Null
Write-Output "done"
