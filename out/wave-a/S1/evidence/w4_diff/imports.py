import json, pefile, re, collections

FILES = [
    ("cab1", "C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"),
    ("cab2", "C:/Users/osakadrift/wifi6-re/cabs/cab2/usbwifi_ndis650.sys"),
    ("cab3", "C:/Users/osakadrift/wifi6-re/cabs/cab3/usbwifi_ndis620.sys"),
    ("cab4", "C:/Users/osakadrift/wifi6-re/cabs/cab4/usbwifi_ndis620.sys"),
]

imp = {}
for tag, p in FILES:
    pe = pefile.PE(p, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    d = {}
    for e in pe.DIRECTORY_ENTRY_IMPORT:
        dll = e.dll.decode().upper()
        d[dll] = sorted({i.name.decode() for i in e.imports if i.name})
    imp[tag] = d
    print("==", tag)
    for dll in d:
        print("  ", dll, len(d[dll]))

for dll in ["NDIS.SYS", "NTOSKRNL.EXE", "NETIO.SYS", "HAL.DLL", "WDFLDR.SYS"]:
    print()
    print("### DLL", dll)
    base = set(imp["cab1"].get(dll, []))
    for tag in ["cab1", "cab2", "cab3", "cab4"]:
        s = set(imp[tag].get(dll, []))
        print(f"  {tag}: n={len(s)} unique_vs_cab1={len(s-base)} missing_vs_cab1={len(base-s)}")
    print("  names only in cab1 (all DLL):", sorted(base - set(imp["cab3"].get(dll, []))))
    print("  names only in cab3:", sorted(set(imp["cab3"].get(dll, [])) - base))
    print("  names only in cab2:", sorted(set(imp["cab2"].get(dll, [])) - base))
    print("  names only in cab1 vs cab2:", sorted(base - set(imp["cab2"].get(dll, []))))
print()
print("=== NDIS.SYS import list cab1:")
for x in imp["cab1"]["NDIS.SYS"]:
    print("  ", x)
print("=== NDIS.SYS import list cab3:")
for x in imp["cab3"]["NDIS.SYS"]:
    print("  ", x)
