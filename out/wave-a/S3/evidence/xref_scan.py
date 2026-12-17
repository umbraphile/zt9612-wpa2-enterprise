import json, re, struct, sys
from capstone import *
from capstone.x86 import *

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
data = open(BIN, 'rb').read()

secs = [('.text',0x1000,0xd11d1,0x400,0xd1200),
        ('.rdata',0xd3000,0x10fec,0xd1600,0x11000),
        ('.data',0xe4000,0x129bb4,0xe2600,0x1a000),
        ('.pdata',0x20e000,0x6810,0xfc600,0x6810),
        ('PAGE',0x215000,0xec0,0x103000,0xec0),
        ('INIT',0x216000,0xd5a,0x104000,0xd5a),
        ('.reloc',0x217000,0x1034,0x104e00,0x1034)]

def off2rva(off):
    for n,va,vs,raw,rs in secs:
        if raw <= off < raw + rs:
            return off - raw + va, n
    return None, None

def rva2off(rva):
    for n,va,vs,raw,rs in secs:
        if va <= rva < va + vs:
            return rva - va + raw
    return None

def getstr(rva, maxlen=200):
    o = rva2off(rva)
    if o is None: return None
    e = data.find(b'\0', o, o + maxlen)
    if e < 0: e = o + maxlen
    try:
        s = data[o:e].decode('latin1')
    except Exception:
        return None
    if len(s) < 3: return None
    return s

# 1) all ASCII strings >=4 in the whole file with rva
pat = re.compile(rb'[\x20-\x7e]{4,}')
strs = []
for m in pat.finditer(data):
    rva, sec = off2rva(m.start())
    if rva is not None:
        strs.append((m.start(), rva, sec, m.group().decode('latin1')))
print('all strings', len(strs))
json.dump([dict(file_offset=a, rva=b, section=c, string=s) for a, b, c, s in strs],
          open(OUT + '/strings_all.json', 'w'), ensure_ascii=False)

# 2) WDI/OID table entries in .data: look for u32 0xe44000XX 4 bytes before aligned name at +0x30
tables = []
for fo, rva, sec, s in strs:
    if (s.startswith('OID_WDI_') or s.startswith('WDI_OID_') or s.startswith('WDI_TASK_') or s.startswith('WDI_INDICATION_')) and sec in ('.data', '.rdata'):
        ent = rva - 0x30
        fo_e = rva2off(ent)
        if fo_e is None: continue
        hdr = data[fo_e:fo_e + 0x30]
        p = struct.unpack('<4Q', hdr[:32])
        num = struct.unpack('<I', hdr[0x2c:0x30])[0]
        tables.append(dict(name=s, string_rva=rva, string_off=fo, entry_rva=ent, entry_off=fo_e,
                           ptrs=[hex(x) if x else None for x in p], num=hex(num)))
print('table entries', len(tables))
json.dump(tables, open(OUT + '/wdi_table.json', 'w'), ensure_ascii=False, indent=1)

# map: rva of every byte within entry (name field / entry start) -> label
label_targets = {}
for t in tables:
    label_targets[t['string_rva']] = ('str', t['name'])
    label_targets[t['entry_rva']] = ('entry', t['name'])
# also all strings
for fo, rva, sec, s in strs:
    if rva not in label_targets:
        label_targets[rva] = ('str', s[:80])

# 3) disassemble .text, collect rip-relative refs
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
text_va, text_vs, text_raw = 0x1000, 0xd11d1, 0x400
code = data[text_raw:text_raw + text_vs]
xrefs = []
for ins in md.disasm(code, text_va):
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            tgt = ins.address + ins.size + op.mem.disp
            if tgt in label_targets:
                kind, name = label_targets[tgt]
                xrefs.append(dict(instr_rva=ins.address, target_rva=tgt, target_kind=kind,
                                  target_name=name, instr='%s %s' % (ins.mnemonic, ins.op_str)))
json.dump(xrefs, open(OUT + '/xrefs_riprel.json', 'w'), ensure_ascii=False, indent=1)
print('riprel xrefs to strings/entries', len(xrefs))

# 4) pointer refs in .data/.rdata: 8-byte qwords equal to string rva (VA 0x140000000+rva)
# For table entries, find other data structures that reference entry or string
qrefs = {}
for i in range(0, len(data) - 8, 1):
    pass
# faster: for each target rva, search bytes of VA
import collections
byname = collections.defaultdict(list)
for fo, rva, sec, s in strs:
    pass
targets = {t['string_rva']: t['name'] for t in tables}
for rva in list(targets):
    va = struct.pack('<Q', 0x140000000 + rva)
    start = 0
    while True:
        j = data.find(va, start)
        if j < 0: break
        r2, sec2 = off2rva(j)
        byname[targets[rva]].append(dict(kind='qword_str', off=j, rva=r2, section=sec2))
        start = j + 1
    # also entry rva
for t in tables:
    for field, val in [('entry', t['entry_rva'])]:
        va = struct.pack('<Q', 0x140000000 + val)
        start = 0
        while True:
            j = data.find(va, start)
            if j < 0: break
            r2, sec2 = off2rva(j)
            byname[t['name']].append(dict(kind='qword_entry', off=j, rva=r2, section=sec2))
            start = j + 1
json.dump(byname, open(OUT + '/qword_refs.json', 'w'), ensure_ascii=False, indent=1)
print('qrefs targets', len(byname))
