import subprocess
OBJDUMP = r"C:/Program Files/LLVM/bin/llvm-objdump.exe"
BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
def dis(lo, hi):
    cmd = [OBJDUMP, "--arch-name=x86-64", "-d", "--x86-asm-syntax=intel", "--no-show-raw-insn",
           "--adjust-vma=0x140000000", f"--start-address={hex(0x140000000+lo)}", f"--stop-address={hex(0x140000000+hi)}", BIN]
    return subprocess.run(cmd, capture_output=True, text=True).stdout
t = dis(0x8d000, 0x96200)
lines = t.splitlines()
for i, l in enumerate(lines):
    if ('+ 0x80]' in l or '+ 0x78]' in l) and 'rsp' not in l and 'rbp' not in l and 'rip' not in l:
        print(l.strip(), '   ||', ' ; '.join(x.strip() for x in lines[i+1:i+3]))
