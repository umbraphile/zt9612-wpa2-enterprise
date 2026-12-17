# rwnx_extra.py — auxiliary static analysis for S4/rwnx_interface.md
# - rebuilds .pdata function ranges, RIP-relative targets and direct call targets
# - finds SAE / PMKID / OWE / key / auth related strings and their code xrefs
# - maps rwnx_send_* name strings to the containing function (msg_tx wrappers)
# - reports which rwnx_send_* wrappers are called from SAE-related functions
# Read-only. Usage: rwnx_extra.py <sys> <out_prefix>
import sys, re, json, struct, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP

KW2 = ['sae', 'pmkid', 'owe', 'auth', 'pmk', 'key', 'eapol', '1x', 'wpa']


def main(path, outp):
    data = open(path, 'rb').read()
    pe = pefile.PE(path, fast_load=True)
    IB = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        secs.append((s.Name.rstrip(b'\0').decode(), s.VirtualAddress,
                     s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

    def o2r(off):
        for n, va, vsz, raw, rsz in secs:
            if raw <= off < raw + rsz:
                return va + (off - raw), n
        return None, None

    # functions from .pdata
    def r2o(rva):
        for n, va, vsz, raw, rsz in secs:
            if va <= rva < va + max(vsz, rsz):
                return raw + (rva - va)
        return None

    ex = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    fo = r2o(ex.VirtualAddress)
    funcs = []
    for i in range(0, ex.Size, 12):
        b, e, u = struct.unpack_from('<3I', data, fo + i)
        if b:
            funcs.append((b, e))
    funcs.sort()
    fb = [f[0] for f in funcs]

    def fof(rva):
        i = bisect.bisect_right(fb, rva) - 1
        if i >= 0 and funcs[i][0] <= rva < funcs[i][1]:
            return funcs[i]
        return None

    tname, tva, tvsz, traw, trsz = [s for s in secs if s[0] == '.text'][0]
    code = data[traw:traw + trsz]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    tmap = {}
    calls = {}
    for insn in md.disasm(code, IB + tva):
        rva = insn.address - IB
        if insn.mnemonic == 'call' and insn.operands and insn.operands[0].type == X86_OP_IMM:
            t = insn.operands[0].imm
            if IB <= t < IB + 0x219000:
                calls.setdefault(t - IB, []).append(rva)
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                tg = insn.address + insn.size + op.mem.disp
                tmap.setdefault(tg - IB, []).append(rva)
                break
            if op.type == X86_OP_IMM and insn.size >= 9 and IB <= op.imm < IB + 0x219000:
                tmap.setdefault(op.imm - IB, []).append(rva)
                break

    # strings
    strs = []
    for m in re.finditer(rb'[\x20-\x7e]{4,}', data):
        rva, sec = o2r(m.start())
        strs.append((rva, len(m.group(0)), m.start(), 'ascii', m.group(0).decode('ascii')))
    for m in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}', data):
        rva, sec = o2r(m.start())
        strs.append((rva, len(m.group(0)) // 2, m.start(), 'utf16le', m.group(0).decode('utf-16le')))

    # map rwnx_send_* name string -> containing function (msg_tx wrapper)
    sendf = {}
    for rva, ln, off, enc, s in strs:
        if s.startswith('rwnx_send_') and enc == 'ascii':
            for irva in tmap.get(rva, []):
                f = fof(irva)
                if f:
                    sendf.setdefault(f[0], []).append(s)
    # consolidate: function -> shortest name string
    sendf = {k: sorted(v, key=len)[0] for k, v in sendf.items()}

    # SAE / auth / key related strings
    rx = re.compile(r'(sae|pmkid|owe|eapol|8021x|1x|auth|pmk|key)', re.I)
    rel = []
    for rva, ln, off, enc, s in strs:
        if rx.search(s) and rva is not None:
            rel.append((rva, ln, off, enc, s))
    out = []
    for rva, ln, off, enc, s in rel:
        xs = tmap.get(rva, [])
        fset = []
        for irva in xs:
            f = fof(irva)
            fr = f[0] if f else None
            cs = []
            if fr is not None:
                for c in calls.get(fr, []):
                    pass
            fset.append({'insn_rva': irva, 'func': fr})
        # calls made by the containing functions into msg_tx wrappers
        md_ = {}
        for it in fset:
            if it['func'] is None:
                continue
            for tgt, callers in calls.items():
                if tgt in sendf and any(it['func'] <= c < (fof(it['func'])[1] if fof(it['func']) else it['func']) for c in callers):
                    md_.setdefault(it['func'], set()).add(sendf[tgt])
        out.append({'str': s, 'rva': rva, 'off': off, 'len': ln, 'enc': enc,
                    'xrefs': fset,
                    'send_calls_from_funcs': {hex(k): sorted(v) for k, v in md_.items()}})
    with open(outp + '.json', 'w', encoding='utf-8') as f:
        json.dump({'send_wrappers': {hex(k): v for k, v in sorted(sendf.items())},
                   'sae_auth_strings': out}, f, ensure_ascii=False, indent=1)
    with open(outp + '.log', 'w', encoding='utf-8') as f:
        f.write('send wrappers (func_rva -> name): %d\n' % len(sendf))
        for k in sorted(sendf):
            f.write('  func 0x%X %s\n' % (k, sendf[k]))
        f.write('\nSAE/auth/key strings: %d\n' % len(out))
        for o in out:
            f.write('\n%s rva=0x%X off=0x%X len=%d %r\n' % (o['enc'], o['rva'], o['off'], o['len'], o['str']))
            for x in o['xrefs']:
                f.write('   insn 0x%X func %s\n' % (x['insn_rva'], hex(x['func']) if x['func'] else None))
            if o['send_calls_from_funcs']:
                f.write('   calls rwnx_send_*: %r\n' % o['send_calls_from_funcs'])
    print('send wrappers', len(sendf), 'sae/auth strings', len(out))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
