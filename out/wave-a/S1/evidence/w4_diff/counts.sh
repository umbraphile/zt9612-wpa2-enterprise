#!/bin/bash
cd C:/Users/osakadrift/wifi6-re
F1=cabs/cab1/usbwifi_ndis650.sys
F2=cabs/cab2/usbwifi_ndis650.sys
F3=cabs/cab3/usbwifi_ndis620.sys
F4=cabs/cab4/usbwifi_ndis620.sys
pats=(
 'WDI_AUTH_ALGO'
 'WPA3'
 'SAE'
 '802\.?1[Xx]'
 'EAPOL'
 'GCMP'
 'CCMP'
 'WDI_TLV'
 'OID_WDI_'
 'WDI_OID_'
 'WDI_TASK'
 '(?i)enterprise'
 'AES'
 'PMKID'
 'OWE'
 '(?i)RWNX'
 'mac80211'
 'wpa\.c'
 'IHV_'
 'NDIS 6\.50'
 'NDIS 6\.20'
 'NdisGetVersion'
 'NDIS_OBJECT_HEADER'
 'WDI_'
 '802\.11'
)
printf 'PATTERN\tcab1\tcab2\tcab3\tcab4\n'
for p in "${pats[@]}"; do
  printf '%s' "$p"
  for f in $F1 $F2 $F3 $F4; do
    n=$(rg -a -o "$p" "$f" | wc -l | tr -d ' \r')
    printf '\t%s' "$n"
  done
  printf '\n'
done
