import struct
from capstone import *
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
IB = 0x140000000
data = open(PATH, "rb").read()
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
for insn in md.disasm(data[0x400+(0x8d800-0x1000):0x400+(0x8db96-0x1000)], IB+0x8d800):
    extra = ""
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            extra += f"   ; -> {insn.address+insn.size+op.mem.disp-IB:#x}"
    print(f"  {insn.address-IB:#x}: {insn.mnemonic} {insn.op_str}{extra}")
