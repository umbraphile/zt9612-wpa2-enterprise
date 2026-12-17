import pefile, sys
PE = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
pe = pefile.PE(PE, fast_load=False)
# build map rva -> name for imports (via IAT entries)
imp = {}
for entry in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
    dll = entry.dll.decode()
    for i in entry.imports:
        imp[i.address - pe.OPTIONAL_HEADER.ImageBase] = (dll, i.name.decode() if i.name else ('ord%d' % i.ordinal))
for a in sys.argv[1:]:
    rva = int(a, 16)
    print(hex(rva), imp.get(rva, 'NOT-IN-IAT'))
