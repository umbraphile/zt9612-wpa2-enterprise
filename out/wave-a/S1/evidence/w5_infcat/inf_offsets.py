import hashlib, sys, json
base = r"C:/Users/osakadrift/wifi6-re/cabs"
files = {
 "cab1": "cab1/usbwifi_ndis650.inf",
 "cab2": "cab2/usbwifi_ndis650.inf",
 "cab3": "cab3/usbwifi_ndis620.inf",
 "cab4": "cab4/usbwifi_ndis620.inf",
}
keys = ["[Version]","Signature","Class","ClassGuid","Provider","PnpLockdown","CatalogFile","DriverVer",
 "[Manufacturer]","%ZTOP%","[ZTOP.NTx86]","[ZTOP.NTamd64]","USB\\VID_350B&PID_9612&REV_0200","USB\\VID_350B&PID_9612&MI_02",
 "USB\\VID_350B&PID_6126&REV_0200","USB\\VID_350B&PID_6126&MI_02","[ZTOP.ndi.NTx86]","[ZTOP.ndi.NTAMD64]",
 "Include","Needs","Characteristics","BusType","AddReg","CopyFiles","*IfType","*MediaType","*PhysicalMediaType",
 "AddService","ServiceType","StartType","ErrorControl","ServiceBinary","LoadOrderGroup","KmdfLibraryVersion",
 "[Strings]","ZTOP                          =","ZTOP.DeviceDesc","ZTOP.Service.DispName","DiskDescription",
 "Ndi,","LowerRange","UpperRange","TraceSwitch","USBMode","WirelessMode_24G","WirelessMode_5G","HeMcsMap","Vht24gOn",
 "EventMessageFile","TypesSupported","SourceDisksNames","SourceDisksFiles","[DestinationDirs]","ZTOP.CopyFiles          = 12",
 "KmdfService","ztopmicro_wdfsect","ZTOP 802.11 Wireless Device Driver","USB 802.11AX Wireless Adapter","ZTOP Microelectronics Corporation"]
out = {}
for cab, rel in files.items():
    p = base + "/" + rel
    raw = open(p, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    lines = raw.split(b"\n")
    off = 0
    info = {"path": "cabs/" + rel, "size": len(raw), "sha256": sha, "crlf": raw.count(b"\r\n"), "lf": raw.count(b"\n"), "bom": raw[:3] == b"\xef\xbb\xbf", "offsets": {}}
    for i, ln in enumerate(lines, 1):
        s = ln.decode("latin-1")
        for k in keys:
            if k in s:
                info["offsets"].setdefault(k, []).append({"line": i, "off_hex": hex(off), "off_dec": off, "text": s.strip()})
        off += len(ln) + 1
    out[cab] = info
print(json.dumps(out, ensure_ascii=True, indent=1))
