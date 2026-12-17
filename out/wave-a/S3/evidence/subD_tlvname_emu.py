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

def emulate(tid, verbose=False):
    eax = 0; ecx = tid; rip = 0x1400a54a0
    for _ in range(300):
        t = ins.get(rip)
        if t is None: return ('NOINSN', hex(rip))
        body = t.split('#')[0].strip()
        parts = body.split(None, 1)
        op = parts[0]; arg = parts[1].strip() if len(parts) > 1 else ''
        if verbose: print('   ', hex(rip), t)
        if op == 'mov' and arg.startswith('eax,'):
            eax = int(arg.split(',')[1].strip(), 0); rip = nxt[rip]
        elif op == 'cmp' and arg.startswith('ecx,'):
            r = arg.split(',')[1].strip()
            eax = eax if r == 'eax' else int(r, 0); rip = nxt[rip]
        elif op == 'sub' and arg.startswith('ecx,'):
            ecx = (ecx - int(arg.split(',')[1].strip(), 0)) & 0xffffffff; rip = nxt[rip]
        elif op == 'add' and arg.startswith('ecx,'):
            ecx = (ecx + int(arg.split(',')[1].strip(), 0)) & 0xffffffff; rip = nxt[rip]
        elif op in ('ja','je','jne','jb','jae','jbe'):
            tgt = int(arg.split()[0], 16)
            cond = {'ja': ecx > eax, 'je': ecx == eax, 'jne': ecx != eax, 'jb': ecx < eax, 'jae': ecx >= eax, 'jbe': ecx <= eax}[op]
            rip = tgt if cond else nxt[rip]
        elif op == 'jmp':
            if arg.startswith('0x'): rip = int(arg.split()[0], 16)
            else: return ('INDIRECT', arg)
        elif op == 'lea' and arg.startswith('rax,'):
            m = re.search(r'# (0x[0-9a-f]+)', t)
            return cstr(int(m.group(1), 16) - 0x140000000)
        elif op == 'ret':
            return 'RET_no_lea'
        else:
            return ('UNSUP', hex(rip), t)
    return 'LOOP'

if __name__ == '__main__':
    ids = [0x20,0x21,0x22,0x23,0x24,0x25,0xb8,0x27,0x26,0x42,0x12,0x9a,0xca,0x130,0x144]
    for tid in ids:
        print('0x%x' % tid, emulate(tid))
