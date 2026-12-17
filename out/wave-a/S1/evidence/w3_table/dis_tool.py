import sys, subprocess, os
OBJDUMP = r"C:/Program Files/LLVM/bin/llvm-objdump.exe"
BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
def dis(lo, hi, out=None):
    cmd = [OBJDUMP, "--arch-name=x86-64", "-d", "--x86-asm-syntax=intel", "--no-show-raw-insn",
           "--adjust-vma=0x140000000", f"--start-address={hex(0x140000000+lo)}", f"--stop-address={hex(0x140000000+hi)}", BIN]
    r = subprocess.run(cmd, capture_output=True, text=True)
    txt = r.stdout
    return txt
if __name__ == "__main__":
    lo = int(sys.argv[1], 16); hi = int(sys.argv[2], 16)
    t = dis(lo, hi)
    if len(sys.argv) > 3:
        open(sys.argv[3], "w").write(t)
    print(t[:20000])
