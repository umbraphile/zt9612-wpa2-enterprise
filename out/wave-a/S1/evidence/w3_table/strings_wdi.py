import re, json, collections
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
SECS = [('.text',0x1000,0xd11d1,0x400),('.rdata',0xd3000,0x10fec,0xd1600),('.data',0xe4000,0x129bb4,0xe2600),
        ('.pdata',0x20e000,0x6810,0xfc600),('PAGE',0x215000,0xec0,0x103000),('INIT',0x216000,0xd5a,0x104000),('.reloc',0x217000,0x1034,0x104e00)]
def o2r(off):
    for nm,va,vs,o in SECS:
        if o <= off < o+vs: return nm, va + (off-o)
    return None, None

strs = []
i = 0
n = len(data)
while i < n:
    j = i
    while j < n and 32 <= data[j] < 127:
        j += 1
    if j - i >= 5:
        sec, rva = o2r(i)
        strs.append((rva, i, sec, data[i:j].decode('latin1')))
    i = j + 1
print("total strings:", len(strs))
wdi = [s for s in strs if 'WDI' in s[3] or 'wdi' in s[3]]
print("WDI strings:", len(wdi))
json.dump(wdi, open("wdi_strings.json","w"), indent=0)
for rva, off, sec, s in wdi[:120]:
    print(f"{rva and hex(rva)} {hex(off)} {sec} {s[:110]}")
