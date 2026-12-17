# rwnx_callers.py — list direct call sites (call rel32) for the rwnx_send_* wrappers.
# Wrapper func -> name is derived from the rwnx_send_* WPP name string lea inside it.
# Read-only. Usage: rwnx_callers.py <sys> <out.log>
import sys, re, struct, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP


def main(path, outp):
    data = open(path, 'rb').read()
    pe = pefile.PE(path, fast_load=True)
    IB = pe.OPTIONAL_HEADER.ImageBase
    secs = [(s.Name.rstrip(b'\0').decode(), s.VirtualAddress, s.Misc_VirtualSize,
             s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

    def o2r(off):
        for n, va, vsz, raw, rsz in secs:
            if raw <= off < raw + rsz:
                return va + (off - raw)

    def r2o(rva):
        for n, va, vsz, raw, rsz in secs:
            if va <= rva < va + max(vsz, rsz):
                return raw + (rva - va)

    fo = r2o(pe.OPTIONAL_HEADER.DATA_DIRECTORY[3].VirtualAddress)
    funcs = []
    for i in range(0, pe.OPTIONAL_HEADER.DATA_DIRECTORY[3].Size, 12):
        b, e, u = struct.unpack_from('<3I', data, fo + i)
        if b:
            funcs.append((b, e))
    funcs.sort()
    fb = [f[0] for f in funcs]

    def fof(rva):
        i = bisect.bisect_right(fb, rva) - 1
        if i >= 0 and funcs[i][0] <= rva < funcs[i][1]:
            return funcs[i]

    strs = {}
    for m in re.finditer(rb'[\x20-\x7e]{4,}', data):
        r = o2r(m.start())
        if r is not None:
            strs[IB + r] = m.group(0).decode('ascii')

    tname, tva, tvsz, traw, trsz = [s for s in secs if s[0] == '.text'][0]
    code = data[traw:traw + trsz]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    calls = {}
    sendf = {}
    for insn in md.disasm(code, IB + tva):
        rva = insn.address - IB
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                t = insn.address + insn.size + op.mem.disp - IB
                if (IB + t) in strs and strs[IB + t].startswith('rwnx_send_'):
                    f = fof(rva)
                    if f:
                        sendf.setdefault(f[0], strs[IB + t])
            elif op.type == X86_OP_IMM and insn.mnemonic == 'call' and IB <= op.imm < IB + 0x219000:
                calls.setdefault(op.imm - IB, []).append(rva)
    lines = []
    lines.append('send wrappers: %d' % len(sendf))
    for f in sorted(sendf):
        cs = calls.get(f, [])
        lines.append('%s func=0x%X callers=%d' % (sendf[f], f, len(cs)))
        for c in cs:
            ff = fof(c)
            lines.append('    call@0x%X in_func=%s' % (c, hex(ff[0]) if ff else 'none'))
    open(outp, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
    print('\n'.join(lines[:4]))
    tot = sum(len(calls.get(f, [])) for f in sendf)
    print('total call sites to wrappers:', tot)


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
