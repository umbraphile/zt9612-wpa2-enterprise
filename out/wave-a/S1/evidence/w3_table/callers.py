import struct, sys, json
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
TEXT_RVA, TEXT_OFF, TEXT_SIZE = 0x1000, 0x400, 0xd11d1
text = data[TEXT_OFF:TEXT_OFF+TEXT_SIZE]

def callers_of(target_rva, maxn=20):
    out = []
    for i in range(len(text)-5):
        if text[i] in (0xE8, 0xE9):
            rel, = struct.unpack_from('<i', text, i+1)
            t = TEXT_RVA + i + 5 + rel
            if t == target_rva:
                out.append((TEXT_RVA+i, 'call' if text[i]==0xE8 else 'jmp'))
                if len(out) >= maxn: break
    return out

if __name__ == "__main__":
    for a in sys.argv[1:]:
        t = int(a, 16)
        print(hex(t), callers_of(t))
