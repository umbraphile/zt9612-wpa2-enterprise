import re, struct, json, pefile
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
SYS = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(SYS, fast_load=True)
data = open(SYS, 'rb').read()
secs = [(s.VirtualAddress, s.VirtualAddress + s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
def raw(rva):
    for a, b, r in secs:
        if a <= rva < b: return r + rva - a
    return None
def rd(rva, n):
    o = raw(rva); return data[o:o+n] if o is not None else b''
names = json.load(open(OUT + "/subD_tlv_names.json"))

# collect lea r9 targets from full disasm
targets = {}
pat = re.compile(r'^\s*([0-9a-f]+):\s+lea\s+r9, \[rip \+ 0x[0-9a-f]+\]\s+#\s*(0x[0-9a-f]+)')
for l in open(OUT + "/text_disasm.txt"):
    m = pat.match(l)
    if m:
        ins = int(m.group(1), 16); tgt = int(m.group(2), 16)
        targets.setdefault(tgt, []).append(ins)

out = []
for tgt, users in sorted(targets.items()):
    rva = tgt - 0x140000000
    hdr = rd(rva, 16)
    if len(hdr) < 16: continue
    ep, cnt, sz, z = struct.unpack('<QHHI', hdr)
    info = {'hdr': hex(rva), 'users': [hex(u) for u in users[:4]], 'raw': hdr.hex(), 'entries': hex(ep), 'count': cnt, 'size': sz, 'z': z}
    epr = ep - 0x140000000 if ep > 0x140000000 else None
    recs = []
    if epr is not None and cnt <= 200 and 4 <= sz <= 0x1000:
        ok = 0
        for i in range(cnt):
            rec = rd(epr + i * 24, 24)
            if len(rec) < 24: break
            t, sub, tid, off, a, b = struct.unpack('<QQHHHH', rec)
            tref = t - 0x140000000 if t > 0x140000000 else None
            if tref is None or not (0 < tref < 0x220000) or off >= sz + 0x10:
                break
            ok += 1
            recs.append((i, tid, off, a, b, tref, names.get(str(tid), '?')))
        info['ok'] = ok
    info['recs'] = recs
    out.append(info)

json.dump(out, open(OUT + "/subD_tables.json", 'w'), indent=1)
for x in out:
    if not x['recs']: continue
    ids = [r[1] for r in x['recs']]
    if 0x3c in ids or any(i in ids for i in (0x20, 0x22, 0x11, 0x0f)):
        print(x['hdr'], 'count', x['count'], 'size', hex(x['size']), 'users', x['users'])
        for r in x['recs']:
            print('    #%d id=0x%03x %-46s off=0x%x a=0x%x b=0x%x t=0x%x' % (r[0], r[1], str(r[6]), r[2], r[3], r[4], r[5]))
