# -*- coding: utf-8 -*-
"""Wrap the XOR-decoded image into a minimal ELF32 riscv32 so llvm-objdump can disassemble it."""
import struct, sys

d = open(r"C:/Users/osakadrift/wifi6-re/cabs/cab0/zt9612_fw.bin", "rb").read()
pl = d[0x1c:]
key = bytes.fromhex("a99a9cbe")
ks = (key * (len(pl) // 4 + 1))[:len(pl)]
x = bytes(a ^ b for a, b in zip(pl, ks))

BASE = 0x61070000
out = sys.argv[1] if len(sys.argv) > 1 else r"C:/Users/osakadrift/wifi6-re/out/wave-a/S4/evidence/fw_decoded.elf"

# ELF32 LE
ehdr_size = 52
shstr = b"\x00.text\x00.shstrtab\x00"
text_off = 0x100
shstr_off = text_off + len(x)
shoff = (shstr_off + len(shstr) + 15) & ~15

ehdr = struct.pack("<16sHHIIIIIHHHHHH",
    b"\x7fELF\x01\x01\x01\x00" + b"\x00"*8,
    2,        # ET_EXEC
    243,      # EM_RISCV
    1,        # EV_CURRENT
    BASE,     # e_entry
    0, 0,     # phoff, shoff (patched below)
    0,        # flags
    ehdr_size, 0, 0,
    40,       # shentsize
    3,        # shnum
    2)        # shstrndx
assert len(ehdr) == 52

sh_null = b"\x00" * 40
sh_text = struct.pack("<IIIIIIIIII",
    1,                # sh_name -> ".text"
    1,                # SHT_PROGBITS
    6,                # SHF_ALLOC|SHF_EXECINSTR
    BASE,             # sh_addr
    text_off,         # sh_offset
    len(x),           # sh_size
    0, 0, 4, 0)
sh_shstr = struct.pack("<IIIIIIIIII",
    7,                # sh_name -> ".shstrtab"
    3,                # SHT_STRTAB
    0, 0,
    shstr_off,
    len(shstr),
    0, 0, 1, 0)

buf = bytearray()
buf += ehdr
buf += b"\x00" * (text_off - len(buf))
buf += x
buf += shstr
buf += b"\x00" * (shoff - len(buf))
buf += sh_null + sh_text + sh_shstr
# patch e_shoff
buf[32:36] = struct.pack("<I", shoff)

open(out, "wb").write(buf)
print("wrote", out, len(buf), "shoff=0x%x" % shoff)
