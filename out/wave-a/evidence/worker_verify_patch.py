import hashlib
src = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
dst = r"C:/Users/osakadrift/wifi6-re/out/wave-a/evidence/patched_TEST_ONLY.sys"
b = bytearray(open(src,'rb').read())
print("src sha256", hashlib.sha256(b).hexdigest())
def chk(off, exp_hex, label):
    got = bytes(b[off:off+len(bytes.fromhex(exp_hex))]).hex()
    print(("OK  " if got == exp_hex else "FAIL"), label, hex(off), "got", got, "exp", exp_hex)
    return got == exp_hex
chk(0x74f97, "0f853e010000", "T1 orig")
chk(0xa7486, "cc"*58, "T2 cave orig (58 cc)")
# check bytes right after cave and before cave
print("bytes before cave 0xa8080:", bytes(b[0xa7480:0xa7486]).hex())
print("bytes after cave 0xa80c0:", bytes(b[0xa749e+0x20-0x20:0xa74a0+0x20]).hex() if False else bytes(b[0xa74c0-0x6:0xa74c0+0x8]).hex())
# apply
b[0x74f97:0x74f97+6] = bytes.fromhex("0f85e9240300")
b[0xa7486:0xa7486+42] = bytes.fromhex("83f8030f854cdcfcff8a442451f6d819c983e102894dbcc745e401ac0f00c745e001000000e902dbfcff")
open(dst,'wb').write(b)
print("patched sha256", hashlib.sha256(b).hexdigest(), "bytes", len(b))
# target computations
def target(rva_next, disp): return rva_next + disp
import struct
d1 = struct.unpack_from("<i", bytes(b), 0x74f97+2)[0]
print("T1 jne target rva", hex(0x75b9d + d1))
d2 = struct.unpack_from("<i", bytes(b), 0xa7486+3)[0]
print("cave jne target", hex(0xa808f + d2))
d3 = struct.unpack_from("<i", bytes(b), 0xa7486+37)[0]
print("cave jmp target", hex(0xa80ab+5 + d3))
