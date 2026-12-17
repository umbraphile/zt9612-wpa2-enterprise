import re, struct, json
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
# .data raw: rva 0xe4000 -> file 0xe2600, size 0x1a000
DEF = 0xe4000 - 0xe2600
lo, hi = 0xe2600, 0xe2600+0x1a000
blob = data[lo:hi]
res = []
for m in re.finditer(rb'[ -~]{6,}', blob):
    s = m.group().decode('latin1')
    if 'OID' in s or 'WDI_' in s:
        res.append((0xe4000 + m.start() - 0, s))  # rva
for rva, s in res:
    print(hex(rva), s[:120])
