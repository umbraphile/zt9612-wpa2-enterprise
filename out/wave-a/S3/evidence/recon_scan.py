import sys, re, json, struct, pefile
from capstone import *
from capstone.x86 import *

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"

pe = pefile.PE(BIN, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXCEPTION']])
data = open(BIN, 'rb').read()
base = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    secs.append(dict(name=s.Name.rstrip(b'\0').decode(), va=s.VirtualAddress, vsize=s.Misc_VirtualSize,
                     raw=s.PointerToRawData, rsize=s.SizeOfRawData))

def off2rva(off):
    for s in secs:
        if s['raw'] <= off < s['raw'] + s['rsize']:
            return off - s['raw'] + s['va'], s['name']
    return None, None

def rva2off(rva):
    for s in secs:
        if s['va'] <= rva < s['va'] + min(s['rsize'], s['vsize']) or (s['va'] <= rva < s['va'] + s['rsize']):
            return rva - s['va'] + s['raw']
    return None

# .pdata functions
funcs = []
if hasattr(pe, 'DIRECTORY_ENTRY_EXCEPTION'):
    for e in pe.DIRECTORY_ENTRY_EXCEPTION:
        b = e.struct.BeginAddress; en = e.struct.EndAddress
        funcs.append((b, en))
funcs.sort()
with open(OUT + '/functions.tsv', 'w') as f:
    f.write("begin_rva\tend_rva\tfile_off_begin\n")
    for b, en in funcs:
        f.write("%x\t%x\t%x\n" % (b, en, rva2off(b) or 0))
print("funcs", len(funcs))

# strings
pat = re.compile(rb'[ -~]{4,}')
wdi_strs = []
for m in pat.finditer(data):
    s = m.group().decode('latin1')
    if re.search(r'(WDI_|OID_WDI|WLAN_|eapol|SAE|PMKID|OWE|802\.1|auth|Auth|AUTH|CIPHER|port|Port)', s):
        rva, sec = off2rva(m.start())
        if sec in ('.rdata', '.data', '.text') or (sec and sec.startswith('rdata')):
            wdi_strs.append(dict(string=s, file_offset=m.start(), rva=rva, section=sec))
with open(OUT + '/all_strings_cand.json', 'w') as f:
    json.dump(wdi_strs, f, ensure_ascii=False, indent=1)
print("cand strings", len(wdi_strs))

# save funcs json
json.dump(funcs, open(OUT + '/funcs.json', 'w'))
