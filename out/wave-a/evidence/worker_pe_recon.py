import sys, pefile
p = sys.argv[1]
pe = pefile.PE(p, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
print("machine", hex(pe.FILE_HEADER.Machine), "chars", hex(pe.FILE_HEADER.Characteristics))
print("ts", hex(pe.FILE_HEADER.TimeDateStamp), "ImageBase", hex(pe.OPTIONAL_HEADER.ImageBase), "SizeOfImage", hex(pe.OPTIONAL_HEADER.SizeOfImage), "EntryRVA", hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
print("subsystem", pe.OPTIONAL_HEADER.Subsystem, "CheckSum", hex(pe.OPTIONAL_HEADER.CheckSum))
for s in pe.sections:
    print("%-10s VA %08x VSize %08x Raw %08x RSize %08x Ch %08x" % (s.Name.rstrip(b"\0").decode(errors="replace"), s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
for e in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
    print("IMPORT", e.dll.decode(), [i.name.decode() if i.name else i.ordinal for i in e.imports][:8])
