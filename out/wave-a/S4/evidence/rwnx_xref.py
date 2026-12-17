# rwnx_xref.py — static cross-reference finder for the ZT9612 x64 WDI driver.
# 1) extracts all ASCII/UTF-16LE strings, computes RVA via PE sections
# 2) disassembles .text with capstone, computes every RIP-relative target
#    (lea/mov/etc. with [rip+disp]) and every 64-bit image-relative immediate
# 3) maps targets onto string starts -> xref list per string
# 4) attributes each instruction to a function via .pdata RUNTIME_FUNCTION
# Read-only. Usage: rwnx_xref.py <sys> <out_prefix>
import sys, re, json, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP

KW = ['rwnx', 'fw_', 'mm_set', 'mm_get', 'sm_', 'me_', 'lmac', 'ace',
      'zt9612', 'ztop', 'ver']


def rva_to_off(secs, rva):
    for name, va, vsz, raw, rsz in secs:
        if va <= rva < va + max(vsz, rsz):
            return raw + (rva - va), name
    return None, None


def off_to_rva(secs, off):
    for name, va, vsz, raw, rsz in secs:
        if raw <= off < raw + rsz:
            return va + (off - raw), name
    return None, None


def main(path, outp):
    data = open(path, 'rb').read()
    pe = pefile.PE(path, fast_load=True)
    IB = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        secs.append((s.Name.rstrip(b'\0').decode('latin1'), s.VirtualAddress,
                     s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
    # ---- strings
    strs = []
    for m in re.finditer(rb'[\x20-\x7e]{4,}', data):
        off = m.start()
        rva, sec = off_to_rva(secs, off)
        strs.append({'off': off, 'rva': rva, 'va': IB + rva if rva is not None else None,
                     'len': len(m.group(0)), 'enc': 'ascii',
                     'str': m.group(0).decode('ascii'), 'sec': sec})
    for m in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}', data):
        off = m.start()
        rva, sec = off_to_rva(secs, off)
        strs.append({'off': off, 'rva': rva, 'va': IB + rva if rva is not None else None,
                     'len': len(m.group(0)) // 2, 'enc': 'utf16le',
                     'str': m.group(0).decode('utf-16le'), 'sec': sec})
    strs.sort(key=lambda x: x['off'] if x['off'] is not None else 0)
    by_va = {}
    for i, s in enumerate(strs):
        if s['va'] is not None:
            by_va.setdefault(s['va'], []).append(i)

    # ---- .pdata function table
    funcs = []
    ex = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    if ex.VirtualAddress:
        fo, _ = rva_to_off(secs, ex.VirtualAddress)
        for i in range(0, ex.Size, 12):
            b, e, u = struct.unpack_from('<3I', data, fo + i)
            if b:
                funcs.append((b, e))
    funcs.sort()
    fb = [f[0] for f in funcs]

    import bisect

    def func_of(rva):
        i = bisect.bisect_right(fb, rva) - 1
        if i >= 0 and funcs[i][0] <= rva < funcs[i][1]:
            return funcs[i]
        return None

    # ---- .text scan
    tname, tva, tvsz, traw, trsz = [s for s in secs if s[0] == '.text'][0]
    code = data[traw:traw + trsz]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    xrefs = {}   # target_va -> list of {insn_rva, kind, mnem}
    n_insn = 0
    n_rip = 0
    for insn in md.disasm(code, IB + tva):
        n_insn += 1
        hit = None
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                hit = (insn.address + insn.size + op.mem.disp, 'riprel')
                break
            if op.type == X86_OP_IMM and insn.size >= 9 and IB <= op.imm < IB + 0x219000:
                hit = (op.imm, 'imm64')
                break
        if hit:
            n_rip += 1
            xrefs.setdefault(hit[0], []).append(
                {'rva': insn.address - IB, 'kind': hit[1], 'mnem': insn.mnemonic})

    out = []
    n_with = 0
    for i, s in enumerate(strs):
        if s['va'] is None:
            continue
        if not any(k in s['str'].lower() for k in KW):
            continue
        xs = xrefs.get(s['va'], [])
        # also pointer-based: qword slots that hold this VA
        ptr_slots = []
        pat = struct.pack('<Q', s['va'])
        start = 0
        while True:
            j = data.find(pat, start)
            if j < 0:
                break
            prva, psec = off_to_rva(secs, j)
            ptr_slots.append({'off': j, 'rva': prva, 'sec': psec,
                              'xrefs': xrefs.get(IB + prva, []) if prva is not None else []})
            start = j + 1
        rows = []
        for x in xs:
            f = func_of(x['rva'])
            rows.append({'insn_rva': x['rva'], 'kind': x['kind'], 'mnem': x['mnem'],
                         'func_begin': f[0] if f else None, 'func_end': f[1] if f else None})
        if xs:
            n_with += 1
        out.append({'str': s['str'], 'enc': s['enc'], 'len': s['len'],
                    'off': s['off'], 'rva': s['rva'], 'sec': s['sec'],
                    'xref_count': len(xs), 'xrefs': rows,
                    'ptr_slots': ptr_slots})
    with open(outp + '.json', 'w', encoding='utf-8') as f:
        json.dump({'image_base': IB, 'text': {'va': tva, 'raw': traw, 'rsz': trsz},
                   'n_insn': n_insn, 'n_rip_ops': n_rip, 'n_funcs_pdata': len(funcs),
                   'strings': out}, f, ensure_ascii=False, indent=1)
    with open(outp + '.log', 'w', encoding='utf-8') as f:
        f.write('image_base 0x%X\n' % IB)
        f.write('text rva 0x%X raw 0x%X size 0x%X\n' % (tva, traw, trsz))
        f.write('insns decoded %d, rip-rel/imm hits %d, pdata funcs %d\n' % (n_insn, n_rip, len(funcs)))
        f.write('matched strings %d, with >=1 direct xref %d\n' % (len(out), n_with))
        f.write('\n--- per-string xrefs (direct insn refs) ---\n')
        for o in out:
            f.write('\n[%s] rva=0x%X off=0x%X len=%d xrefs=%d ptrs=%d %r\n' % (
                o['sec'], o['rva'], o['off'], o['len'], o['xref_count'],
                len(o['ptr_slots']), o['str']))
            for r in o['xrefs']:
                f.write('   insn_rva=0x%X %s %s func=0x%X-0x%X\n' % (
                    r['insn_rva'], r['kind'], r['mnem'],
                    r['func_begin'] or 0, r['func_end'] or 0))
            for p in o['ptr_slots']:
                f.write('   ptr_slot off=0x%X rva=0x%X sec=%s xrefs=%d\n' % (
                    p['off'], p['rva'], p['sec'], len(p['xrefs'])))
                for r in p['xrefs']:
                    f.write('      insn_rva=0x%X %s %s\n' % (r['rva'], r['kind'], r['mnem']))
    print('insns', n_insn, 'riptargets', n_rip, 'funcs', len(funcs))
    print('matched', len(out), 'with xref', n_with)


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
