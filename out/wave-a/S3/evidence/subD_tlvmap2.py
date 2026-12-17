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
def cstr(rva):
    o = raw(rva); e = data.index(b'\0', o)
    return data[o:e].decode('ascii', 'replace')

ins = {}
for l in open(OUT + "/subD_tlvname_func.txt"):
    m = re.match(r'^\s*([0-9a-f]+):\s+(.*)$', l)
    if m:
        a = int(m.group(1), 16)
        if a < 0x1400a67b0:
            ins[a] = m.group(2).strip()
addrs = sorted(ins)
nxt = {a: addrs[i+1] for i, a in enumerate(addrs[:-1])}

def emu(tid):
    regs = {'eax': 0, 'ecx': tid}
    zf = cf = 0
    rip = 0x1400a54a0
    for _ in range(600):
        t = ins.get(rip)
        if t is None: return None
        body = t.split('#')[0].strip()
        parts = body.split(None, 1)
        op = parts[0]; arg = parts[1].strip() if len(parts) > 1 else ''
        if op == 'mov' and arg.startswith('eax,'):
            regs['eax'] = int(arg.split(',')[1].strip(), 0); rip = nxt[rip]; continue
        if op == 'cmp':
            r = arg.split(',')[1].strip()
            v = regs[r] if r in regs else int(r, 0)
            zf = 1 if regs['ecx'] == v else 0
            cf = 1 if regs['ecx'] < v else 0
            rip = nxt[rip]; continue
        if op == 'sub' and arg.startswith('ecx,'):
            v = int(arg.split(',')[1].strip(), 0)
            res = (regs['ecx'] - v) & 0xffffffff
            cf = 1 if regs['ecx'] < v else 0
            zf = 1 if res == 0 else 0
            regs['ecx'] = res; rip = nxt[rip]; continue
        if op == 'add' and arg.startswith('ecx,'):
            v = int(arg.split(',')[1].strip(), 0)
            res = (regs['ecx'] + v) & 0xffffffff
            zf = 1 if res == 0 else 0; cf = 1 if res < regs['ecx'] else 0
            regs['ecx'] = res; rip = nxt[rip]; continue
        if op in ('ja','je','jne','jb','jae','jbe'):
            tgt = int(arg.split()[0], 16)
            cond = {'ja': (cf == 0 and zf == 0), 'je': zf == 1, 'jne': zf == 0,
                    'jb': cf == 1, 'jae': cf == 0, 'jbe': (cf == 1 or zf == 1)}[op]
            rip = tgt if cond else nxt[rip]; continue
        if op == 'jmp':
            if arg.startswith('0x'): rip = int(arg.split()[0], 16); continue
            return None
        if op == 'lea' and arg.startswith('rdx,'):
            rip = nxt[rip]; continue
        if op == 'lea' and arg.startswith('rax,'):
            m = re.search(r'# (0x[0-9a-f]+)', t)
            return cstr(int(m.group(1), 16) - 0x140000000)
        if op == 'mov' and arg.startswith('ecx, dword ptr'):
            off = int(t.split('+')[-1].split(']')[0].strip(), 16)
            val = struct.unpack('<i', data[raw(off + 4*regs['ecx']):raw(off + 4*regs['ecx'])+4])[0]
            return jt_target(0x140000000 + val)
        if op == 'ret':
            return None
        return None
    return None

def jt_target(rip):
    for _ in range(30):
        t = ins.get(rip)
        if t is None: return None
        body = t.split('#')[0].strip()
        parts = body.split(None, 1); op = parts[0]; arg = parts[1].strip() if len(parts) > 1 else ''
        if op == 'lea' and arg.startswith('rax,'):
            m = re.search(r'# (0x[0-9a-f]+)', t)
            return cstr(int(m.group(1), 16) - 0x140000000)
        if op == 'ret': return None
        rip = nxt[rip]
    return None

if __name__ == '__main__':
    res = {}
    for tid in range(0, 0x400):
        try: res[tid] = emu(tid)
        except Exception as e: res[tid] = 'ERR' + str(e)
    json.dump({str(k): v for k, v in res.items()}, open(OUT + "/subD_tlv_names.json", 'w'), indent=1)
    want = ('AUTH', 'ALGORITHM', 'CIPHER', 'CAPABIL', 'BAND', 'FIRMWARE', 'INTERFACE', 'STATION', 'KEY', 'PMKID', 'SAE', 'OWE', 'CONNECT', 'PRIVACY')
    for tid, v in res.items():
        if v and any(w in v for w in want):
            print('0x%03x %s' % (tid, v))
