import pefile, struct, bisect, json, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(BIN, fast_load=True)

SECS = []
for s in pe.sections:
    SECS.append((s.Name.decode().rstrip("\x00"), s.VirtualAddress,
                 max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData))

DATA = open(BIN, "rb").read()

def rva2off(rva):
    for name, va, sz, off in SECS:
        if va <= rva < va + sz:
            return off + (rva - va), name
    return None, None

def read(rva, n):
    off, _ = rva2off(rva)
    return DATA[off:off+n] if off is not None else None

def cstr(rva, maxlen=256):
    off, sec = rva2off(rva)
    if off is None: return None, None
    end = DATA.find(b"\x00", off, off + maxlen)
    if end < 0: end = off + maxlen
    raw = DATA[off:end]
    return raw.decode("ascii", "replace"), sec

FBEG, FEND = 0xa54a0, 0xa67b0
code = read(FBEG, FEND - FBEG)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
insns, addrs = {}, []
for ins in md.disasm(code, 0x140000000 + FBEG):
    insns[ins.address] = ins
    addrs.append(ins.address)
print("insns", len(insns), "end coverage", hex(addrs[-1] + insns[addrs[-1]].size))
print("mnemonics", sorted(set(i.mnemonic for i in insns.values())))

def emu(val):
    ecx = val & 0xffffffff
    eax = 0
    Cf = Zf = 0
    pc = 0x140000000 + FBEG
    for _ in range(500):
        ins = insns.get(pc)
        if ins is None:
            return ("NOPC", pc, None)
        m = ins.mnemonic
        ops = ins.operands
        if pc == 0x1400a6360:
            # jump table: mov ecx,[rdx+4*rcx+0xdf2f8]; add rcx,rdx; jmp rcx   (rdx = ImageBase)
            idx = ecx
            assert idx <= 0x5e, (hex(pc), hex(idx))
            ent = struct.unpack_from("<i", DATA, 0xdf2f8 - 0xd3000 + 0xd1600 + idx * 4)[0]
            pc = 0x140000000 + ent
            continue
        if m == "mov":
            eax = ops[1].imm & 0xffffffff
        elif m == "add":
            assert ins.reg_name(ops[0].reg) == "ecx", (hex(pc), ins.op_str)
            pre = ecx
            ecx = (ecx + ops[1].imm) & 0xffffffff
            Cf = 1 if ecx < pre else 0
            Zf = 1 if ecx == 0 else 0
        elif m == "cmp":
            left = ecx if ins.reg_name(ops[0].reg) == "ecx" else eax
            right = eax if ops[1].type == 1 else (ops[1].imm & 0xffffffff)
            res = (left - right) & 0xffffffff
            Cf = 1 if left < right else 0
            Zf = 1 if res == 0 else 0
        elif m == "sub":
            assert ins.reg_name(ops[0].reg) == "ecx", (hex(pc), ins.op_str)
            right = ops[1].imm & 0xffffffff
            pre = ecx
            ecx = (ecx - right) & 0xffffffff
            Cf = 1 if pre < right else 0
            Zf = 1 if ecx == 0 else 0
        elif m == "lea":
            op = ops[1]
            assert ops[0].type == 1 and op.type == 3 and op.mem.base != 0, (hex(pc), ins.op_str)
            eax = (pc + ins.size + op.mem.disp) & 0xffffffffffffffff
        elif m == "ret":
            return ("RET", None, eax)
        elif m == "jmp":
            pc = ops[0].imm; continue
        elif m in ("ja", "je", "jne", "jb", "jae", "jbe"):
            cond = {"ja": Cf == 0 and Zf == 0, "jae": Cf == 0, "jb": Cf == 1,
                    "jbe": Cf == 1 or Zf == 1, "je": Zf == 1, "jne": Zf == 0}[m]
            if cond:
                pc = ops[0].imm; continue
        else:
            return ("UNK_" + m, pc, None)
        i = bisect.bisect_left(addrs, pc)
        assert addrs[i] == pc
        pc = pc + ins.size
    return ("LOOP", pc, None)

results = {}
errs = []
for t in range(0, 0x10000):
    kind, pc, ret = emu(t)
    if kind != "RET":
        errs.append((t, kind, hex(pc)))
        continue
    s, sec = cstr(ret - 0x140000000, 300)
    results[t] = (ret, s, sec)

print("errors", len(errs), errs[:10])
named = {t: v for t, v in results.items() if v[1] is not None}
print("ids returning ptr:", len(results), "readable:", len(named))
# show sample
for t in list(results)[:20]:
    print(hex(t), hex(results[t][0]), results[t][2], repr(results[t][1]))
print("---- unique strings")
uniq = {}
for t, v in results.items():
    uniq.setdefault(v[1], []).append(t)
print("unique", len(uniq))
json.dump({str(t): v for t, v in results.items()}, open(r"C:/Users/osakadrift/wifi6-re/out/wave-a/S2/evidence/_scripts/idmap_raw.json", "w"), indent=0)
