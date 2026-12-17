import struct, collections
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
for nm, rva0, off0, sz in (('.rdata',0xd3000,0xd1600,0x11000), ('.data',0xe4000,0xe2600,0x1a000)):
    seq = []
    for r in range(rva0, rva0+sz-4, 4):
        v, = struct.unpack_from('<I', data, off0 + (r-rva0))
        if 0x0d000000 <= v <= 0x0dffffff:
            seq.append((r, v))
    # group contiguous runs
    print(f"== {nm}: aligned dwords in 0x0d......: {len(seq)}")
    run = []
    out = []
    for r, v in seq:
        if run and r == run[-1][0] + 4: run.append((r,v))
        else:
            if run: out.append(run)
            run = [(r,v)]
    if run: out.append(run)
    for run in out:
        if len(run) >= 2:
            print(f"  run at {hex(run[0][0])} len={len(run)}:", [hex(v) for _,v in run[:20]])
    sing = [ (hex(r), hex(v)) for run in out if len(run)==1 for r,v in run ]
    print("  singletons:", len(sing), sing[:20])
