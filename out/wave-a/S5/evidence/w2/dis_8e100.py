import struct
from capstone import *
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
IB = 0x140000000
data = open(PATH, "rb").read()
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
# find calls to 0x8d6a8 and disasm 0x8e100 region
text = data[0x400:0x400+0xd1200]
for i in range(len(text)-5):
    if text[i] == 0xE8:
        rel = struct.unpack_from("<i", text, i+1)[0]
        tgt = 0x1000 + i + 5 + rel
        if tgt == 0x8d6a8:
            print("call 0x8d6a8 at", hex(0x1000+i))
print("\n== disasm 0x8e100 (first 0x300) ==")
for insn in md.disasm(text[0x8e100-0x1000:0x8e100-0x1000+0x300], IB+0x8e100):
    extra = ""
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            extra += f"   ; -> {insn.address+insn.size+op.mem.disp-IB:#x}"
    print(f"  {insn.address-IB:#x}: {insn.mnemonic} {insn.op_str}{extra}")
