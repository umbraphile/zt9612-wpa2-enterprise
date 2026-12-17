import pefile, struct, sys, re, subprocess

PE = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(PE, fast_load=True)
data = open(PE, 'rb').read()

def off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def rdstr(rva, maxn=200):
    o = off(rva)
    e = data.find(b'\0', o, o + maxn)
    raw = data[o:e]
    try:
        return raw.decode('ascii')
    except Exception:
        try:
            return raw.decode('utf-16-le')
        except Exception:
            return raw.hex()

# dump disasm for a range using llvm-objdump
OBJ = r"C:/Program Files/LLVM/bin/llvm-objdump.exe"
def disasm(start, stop):
    out = subprocess.run([OBJ, '--arch-name=x86-64', '-d', '--x86-asm-syntax=intel',
                          '--no-show-raw-insn', '--start-address=%d' % start,
                          '--stop-address=%d' % stop, '--adjust-vma=0x140000000', PE],
                         capture_output=True, text=True).stdout
    return out

# ---- 1. jump table at 0xdf2f8 ----
jt_rva = 0xdf2f8
n = 0x5f
o = off(jt_rva)
vals = struct.unpack_from('<%dI' % n, data, o)
print("jump table entries:", n)
for k, v in enumerate(vals):
    tlv_id = 0x10e + k
    print(hex(tlv_id), hex(0x140000000 + v))
