# rwnx_msglen.py — verify that each rwnx_send_* wrapper (identified by its WPP
# name string lea) passes, to the message allocator (0x1E1A8 = rwnx_msg_zalloc-like),
# the message id whose index in the .rdata MM name table (0xD4870) spells the
# matching MM_*_REQ name.  Read-only. Usage: rwnx_msglen.py <sys> <out.log>
import sys, re, struct, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import (X86_OP_MEM, X86_OP_IMM, X86_OP_REG, X86_REG_RIP,
                          X86_REG_ECX, X86_REG_RCX, X86_REG_RDX, X86_REG_R9D,
                          X86_REG_R9, X86_REG_R8D, X86_REG_R8)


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

    def s_at_rva(rva):
        o = r2o(rva)
        if o is None:
            return None
        e = data.find(b'\0', o, o + 120)
        try:
            t = data[o:e].decode('ascii')
            if all(0x20 <= ord(c) < 0x7f for c in t) and len(t) >= 3:
                return t
        except Exception:
            pass
        return None

    # MM name table at 0xD4870 (index = msg index, verified: 36=MM_KEY_ADD_REQ)
    mmtab = {}
    for i in range(0, 96):
        q = struct.unpack_from('<Q', data, r2o(0xD4870 + i * 8))[0]
        if q == 0:
            continue
        mmtab[i] = s_at_rva(q - IB)
    # DBG/SCAN/TWT/TDLS tables
    other = {}
    for base in (0xD4530, 0xD47C0, 0xD47E8, 0xD4820):
        for i in range(0, 64):
            q = struct.unpack_from('<Q', data, r2o(base + i * 8))[0]
            if q == 0:
                continue
            n = s_at_rva(q - IB)
            if n:
                other[n] = (base, i)

    strs = {}
    for m in re.finditer(rb'[\x20-\x7e]{4,}', data):
        r = o2r(m.start())
        if r is not None:
            strs[IB + r] = m.group(0).decode('ascii')

    tname, tva, tvsz, traw, trsz = [s for s in secs if s[0] == '.text'][0]
    code = data[traw:traw + trsz]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insns = []
    for insn in md.disasm(code, IB + tva):
        insns.append(insn)
    idx = {insn.address - IB: i for i, insn in enumerate(insns)}

    # wrapper func -> name
    sendf = {}
    for insn in insns:
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                t = insn.address + insn.size + op.mem.disp - IB
                if (IB + t) in strs and strs[IB + t].startswith('rwnx_send_'):
                    f = fof(insn.address - IB)
                    if f:
                        sendf.setdefault(f[0], (strs[IB + t], f[1]))

    lines = []
    lines.append('MM name table .rdata 0xD4870: %d names; sample idx 0x24=%s 0x25=%s' % (
        len(mmtab), mmtab.get(0x24), mmtab.get(0x25)))
    lines.append('')
    lines.append('wrapper_name | func | lea_insn | id_imm | MM_table_name[id] | param_len | dest_id')
    for f0 in sorted(sendf):
        name, f1 = sendf[f0]
        # find call to 0x1E1A8 inside the function
        idimm = plen = dst = None
        for i, insn in enumerate(insns):
            rva = insn.address - IB
            if not (f0 <= rva < f1):
                continue
            if insn.mnemonic == 'call' and insn.operands and insn.operands[0].type == X86_OP_IMM \
               and insn.operands[0].imm - IB == 0x1E1A8:
                # walk back
                j = i - 1
                while j >= 0 and j > i - 16:
                    p = insns[j]
                    if p.operands and p.operands[0].type == X86_OP_REG:
                        r = p.operands[0].reg
                        if r in (X86_REG_ECX, X86_REG_RCX) and idimm is None:
                            if len(p.operands) > 1 and p.operands[1].type == X86_OP_IMM:
                                idimm = p.operands[1].imm & 0xffffffff
                            elif len(p.operands) > 1 and p.operands[1].type == X86_OP_MEM and p.operands[1].mem.base == X86_REG_RDX:
                                idimm = p.operands[1].mem.disp & 0xffffffff
                        if r in (X86_REG_R9D, X86_REG_R9) :
                            if len(p.operands) > 1 and p.operands[1].type == X86_OP_IMM:
                                plen = p.operands[1].imm
                            elif len(p.operands) > 1 and p.operands[1].type == X86_OP_MEM and p.operands[1].mem.base == X86_REG_RDX:
                                plen = p.operands[1].mem.disp & 0xffffffff
                        if r in (X86_REG_R8D, X86_REG_R8):
                            if len(p.operands) > 1 and p.operands[1].type == X86_OP_IMM:
                                dst = p.operands[1].imm
                            elif len(p.operands) > 1 and p.operands[1].type == X86_OP_MEM and p.operands[1].mem.base == X86_REG_RDX:
                                dst = p.operands[1].mem.disp & 0xffffffff
                    j -= 1
                break
        nm = mmtab.get(idimm) if idimm is not None else None
        lines.append('%s | 0x%X | %s | %s | %s | %s | %s' % (
            name, f0, '', hex(idimm) if idimm is not None else None, nm,
            hex(plen) if plen is not None else None, hex(dst) if dst is not None else None))
    open(outp, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
    print('\n'.join(lines))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
