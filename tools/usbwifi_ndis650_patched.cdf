; CDF for makecat: builds dist\usbwifi_ndis650_patched.cat from dist\usbwifi_ndis650.inf + .sys
; Run from repo root:  makecat tools\usbwifi_ndis650_patched.cdf
; CatalogVersion=2 + HashAlgorithms=SHA256 -> SHA-256 catalog (CTL 1.3.6.1.4.1.311.12.1.3),
; like the vendor catalog; <HASH> prefix + ATTR1 File= are required for v2 members.
[CatalogHeader]
Name=usbwifi_ndis650_patched.cat
ResultDir=dist
CatalogVersion=2
HashAlgorithms=SHA256
PublicVersion=0.1
EncodingType=0x00010001
CATATTR1=0x10010001:OSAttr:2:10.0

[CatalogFiles]
<HASH>usbwifi_ndis650.inf=dist\usbwifi_ndis650.inf
<HASH>usbwifi_ndis650.infATTR1=0x11010001:File:usbwifi_ndis650.inf
<HASH>usbwifi_ndis650.sys=dist\usbwifi_ndis650.sys
<HASH>usbwifi_ndis650.sysATTR1=0x11010001:File:usbwifi_ndis650.sys
