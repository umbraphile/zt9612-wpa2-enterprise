[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$dir = "C:\Users\osakadrift\wifi6-re\out\wave-b"
$iface = "Беспроводная сеть 2"
function Save($name, $text) { [System.IO.File]::WriteAllText((Join-Path $dir $name), $text, (New-Object System.Text.UTF8Encoding($false))) }

# copy exported profile to an ASCII path
$src = Get-ChildItem (Join-Path $dir "profiles") -Filter *.xml | Select-Object -First 1
Copy-Item $src.FullName (Join-Path $dir "profiles\IKBFU-WiFi.xml") -Force
Save "06_profile_sha.txt" ((Get-FileHash (Join-Path $dir "profiles\IKBFU-WiFi.xml") -Algorithm SHA256).Hash + "  IKBFU-WiFi.xml`r`n")

$t = netsh wlan add profile filename=(Join-Path $dir "profiles\IKBFU-WiFi.xml") interface="$iface" user=current | Out-String
Save "07_add_profile.txt" $t

$t = netsh wlan show profiles interface="$iface" | Out-String
Save "08_profiles_ztop.txt" $t

$t0 = Get-Date
$t = netsh wlan connect name="IKBFU-WiFi" ssid="IKBFU-WiFi" interface="$iface" | Out-String
Save "09_connect_cmd.txt" $t
Start-Sleep -Seconds 10
Save "10_interfaces_after10s.txt" (netsh wlan show interfaces | Out-String)
Start-Sleep -Seconds 12
Save "11_interfaces_after22s.txt" (netsh wlan show interfaces | Out-String)
Start-Sleep -Seconds 10
Save "12_interfaces_after32s.txt" (netsh wlan show interfaces | Out-String)

try {
    $ev = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WLAN-AutoConfig/Operational'; StartTime=$t0.AddSeconds(-5)} -ErrorAction Stop |
        Select-Object TimeCreated, Id, LevelDisplayName, Message | Format-List | Out-String -Width 220
    Save "13_wlan_events.txt" $ev
} catch {
    Save "13_wlan_events.txt" ("ERR: " + $_.Exception.Message)
}
Write-Output "done"
