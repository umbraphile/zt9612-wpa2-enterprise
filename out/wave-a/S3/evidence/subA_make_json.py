# -*- coding: utf-8 -*-
# Builds subA_auth_connect.json ; instruction texts pulled from capstone so no typos.
import json
from capstone import *
BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
d = open(BIN, 'rb').read()
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
INS = {}
import re as _re
for _l in open(OUT + "/text_disasm.txt", encoding="utf-8", errors="replace"):
    _m = _re.match(r"^([0-9a-f]+):\s+(.*)$", _l.rstrip("\n"))
    if not _m: continue
    _a = int(_m.group(1), 16) - 0x140000000
    _t = _m.group(2).replace("\t", " ").strip()
    _t = _t.split(" # ")[0].strip()
    _t = _re.sub(r"\s*<\.[^>]*>", "", _t).strip()
    if _a not in INS:
        INS[_a] = (_t, "")

def txt(rva):
    if rva not in INS:
        for k in range(1, 6):
            if rva - k in INS:
                rva = rva - k
                break
    t = INS[rva][0]
    return t

def fo(rva):
    if 0x1000 <= rva < 0x1000 + 0xd11d1: return rva - 0xc00
    if 0xd3000 <= rva < 0xd3000 + 0x10fec: return rva - 0x1a00
    if 0xe4000 <= rva < 0xe4000 + 0x129bb4: return rva - 0x1a00
    return None

C = []
def cmp(func, rva, const, branch, meaning):
    C.append({"func_rva": "0x%x" % func, "instr_rva": "0x%x" % rva,
              "file_offset": ("0x%x" % fo(rva)) if fo(rva) is not None else "n/a", "instr": txt(rva), "const": const,
              "branch_target": ("0x%x" % branch) if branch else "", "meaning": meaning})

# ---- 0x77044: WDI_AUTH_ALGORITHM -> nl80211 auth_type (sub edx cascade) ----
F = 0x77044
cmp(F, 0x77044, 1, 0x77088, "sub edx,1 -> orig=1 (WDI_AUTH_ALGO_80211_OPEN) -> [rcx]=0 (NL80211_AUTHTYPE_OPEN_SYSTEM)")
cmp(F, 0x77049, 2, 0x77081, "orig=2 (WDI_AUTH_ALGO_80211_SHARED_KEY) -> [rcx]=1 (SHARED_KEY)")
cmp(F, 0x7704e, 3, 0x7707a, "orig=3 (WDI_AUTH_ALGO_WPA, enterprise 802.1X) -> [rcx]=3 (NL80211_AUTHTYPE_NETWORK_EAP)")
cmp(F, 0x77053, 4, 0x77088, "orig=4 (WDI_AUTH_ALGO_WPA_PSK) -> [rcx]=0 (OPEN_SYSTEM)")
cmp(F, 0x77058, 6, 0x7707a, "orig=6 (WDI_AUTH_ALGO_RSNA = WPA2-Enterprise) -> [rcx]=3 (NETWORK_EAP)")
cmp(F, 0x7705d, 7, 0x77088, "orig=7 (WDI_AUTH_ALGO_RSNA_PSK = WPA2-PSK) -> [rcx]=0 (OPEN_SYSTEM)")
cmp(F, 0x77062, 8, 0x77073, "orig=8 (WDI_AUTH_ALGO_WPA3_ENT_192) -> [rcx]=4 (NL80211_AUTHTYPE_SAE)")
cmp(F, 0x77067, 9, 0x77073, "cmp edx,1 after cascade -> orig=9 (WDI_AUTH_ALGO_WPA3_SAE) -> [rcx]=4 (SAE)")
cmp(F, 0x7706c, -1, None, "fallthrough (orig=0 UNKNOWN, 5 WPA_NONE, 10 OWE, 11 WPA3_ENT, >11): mov dword [rcx],8 -> NL80211_AUTHTYPE_AUTOMATIC; no log, no error")
# ---- 0x7708c: cipher normaliser ----
F = 0x7708c
cmp(F, 0x77094, 0x100, 0x77139, "cmp edx,0x100; je -> in=0x100 (USE_GROUP) -> [rcx]=0xfac00")
cmp(F, 0x770a2, 8, 0x770f0, "cmp edx,8; je -> in=8 (GCMP) -> [rcx]=0xfac08")
cmp(F, 0x770a9, 1, 0x77160, "in=1 (WEP40) -> [rcx]=0xfac01")
cmp(F, 0x770b2, 2, 0x770e8, "in=2 (TKIP) -> [rcx]=0xfac02")
cmp(F, 0x770b7, 4, 0x770e0, "in=4 (CCMP) -> [rcx]=0xfac04")
cmp(F, 0x770bc, 5, 0x770d5, "in=5 (WEP104) -> [rcx]=0xfac05")
cmp(F, 0x770c1, 6, 0x770ca, "in=6 (BIP/AES-CMAC) -> [rcx]=0xfac06 (fallthrough after cmp edx,1)")
cmp(F, 0x770f8, 9, 0x77131, "sub edx,9 cascade: in=9->0xfac09, 10->0xfac0a, 11->0xfac0b, 12->0xfac0c, 13->0xfac0d (je targets 0x77131/0x77129/0x77121/0x77119/0x77111)")
cmp(F, 0x77141, 0x101, 0x77160, "cmp r8d,0x101; je -> in=0x101 (WEP) -> [rcx]=0xfac01")
cmp(F, 0x770c1, 7, 0x7714a, "jne 0x7714a for in=3,7 or >13 (cmp edx,1 at 0x770c1 and 0x77010c): [rcx]=0, log 0xc6260 'Error: Unsupported AlgorithmId %u' (r8d=orig) -> cipher becomes 0")
# ---- 0x756ec: auth-IE builder, raw WDI auth [rbx+0x48] ----
F = 0x756ec
cmp(F, 0x75774, 3, 0x75800, "sub r8d,3 (r8d=[rbx+0x48]=raw WDI auth); je -> auth=3 (WPA): WPA vendor IE 0xdd (OUI 00-50-F2 type 1), AKM byte=cl=1 (802.1X), len 0x20")
cmp(F, 0x7577e, 4, 0x757fc, "auth=4 (WPA_PSK): WPA vendor IE 0xdd, AKM=cl=2 (PSK)")
cmp(F, 0x75784, 6, 0x757cc, "auth=6 (RSNA/WPA2-Enterprise): RSN IE 0x30 (OUI 00-0F-AC), AKM=cl=1 (802.1X)")
cmp(F, 0x7578a, 7, 0x757c8, "auth=7 (RSNA_PSK): RSN IE 0x30, AKM=cl=2 (PSK)")
cmp(F, 0x75790, 8, 0x757c8, "auth=8 (WPA3_ENT_192): RSN IE 0x30, cl=2; AKM byte overwritten to 8 (SAE) later at 0x75866")
cmp(F, 0x75796, 9, 0x757c8, "cmp r8d,1; je -> auth=9 (WPA3_SAE): RSN IE 0x30, cl=2; AKM overwritten to 8 (SAE) at 0x75866")
cmp(F, 0x7579c, -1, None, "default (auth=0,1,2,5,10 OWE,11,>11): log 0xc5c00 'the auth algo no need fill ie, auth=%d' (0x757a7), memset([rbx+0x54],0,0x100) @0x757be, jmp 0x758c6 -> NO IE built, NO error")
cmp(F, 0x75866, 4, 0x7586c, "cmp [rbx+0x38],4 (internal auth==SAE, i.e. raw 8/9) -> mov al,8 -> AKM suite selector=8 (SAE)")
cmp(F, 0x75870, 1, 0x7587a, "cmp [rbx+0x15c],1 (mfp==1) -> cmove eax,6 -> AKM selector 6 (PSK-SHA256) for non-SAE when mfp==1")
cmp(F, 0x7589c, 1, 0x758a3, "cmp ecx,1 (mfp) -> RSN caps byte 0xc0 (MFPC|MFPR) if mfp==1 else 0x80; extra AKM 6 written @0x758ae")
# ---- 0x75968: IHV_Infra_Set_Connect ----
F = 0x75968
cmp(F, 0x75b03, 4, 0x75b23, "cmp [rbx+0x38],4 (internal auth==SAE) -> je -> [rbx+0x15c]=1 (MFP forced for WPA3)")
cmp(F, 0x75b09, 0, 0x75b23, "cmp byte [rsp+0x50],0 (MFPC parsed from BSS RSN IE by 0x77b4c) !=0 -> [rbx+0x15c]=1")
cmp(F, 0x75b6f, 0xfac01, 0x75cfe, "lea eax,[rdx-0xfac01] then test eax,0xfffffffb @0x75b75 -> cipher in {0xfac01,0xfac05}=WEP40/WEP104 -> WEP path (log 0xc5ce0), NO auth check")
cmp(F, 0x75b86, 0xfac04, 0x75c7a, "cmp edx,0xfac04 -> unicast CCMP path; jne -> TKIP/other")
cmp(F, 0x75b92, 0xfffffff3, 0x75cdb, "test eax,0xfffffff3 (eax=internal auth) !=0 -> reject @0x75cdb: log 0xc5da0 'Unknown UnicastAlgorithm', zero pairwise/AKM/IE. Allowed only {0,4,8} -> REJECT auth=1 (SHARED_KEY), 2, 3 (NETWORK_EAP = WDI 3 WPA / 6 RSNA), 5,6,7")
cmp(F, 0x75b9d, 0xc, 0x75cdb, "cmp eax,0xc; je -> reject (auth=12 also rejected)")
cmp(F, 0x75bcb, 0xfffffff7, 0x75bf7, "after CCMP accept ([S+0x54]=group, [S+0x58]=1, [S+0x5c]=0xfac04 @0x75bb2-0x75bc3): test eax,0xfffffff7 -> auth in {0,8} (OPEN/AUTOMATIC) -> @0x75bf7 [S+0x70]=1, [S+0x74]=0xfac02 (AKM suite PSK)")
cmp(F, 0x75bd2, 4, 0x75c20, "cmp eax,4 (SAE) -> log 0xc5d40 '===> WLAN_CIPHER_SUITE_CCMP with SAE (WPA3-Personal)' @0x75bd7; auth_type=4; AKM=0xfac08 (SAE); [S+0x4c]=1")
cmp(F, 0x75c3a, 0xfffffff7, 0x75c62, "(IE selection) test eax,0xfffffff7: auth in {0,8} -> IE=0xd74b0 (RSN CCMP/CCMP/PSK, 0x16 bytes)")
cmp(F, 0x75c41, 4, 0x75d83, "auth==4 (SAE) -> IE=0xd74c8 (RSN CCMP/CCMP, AKM PSK+SAE, caps 0xc0, extra AKM6, 0x1c bytes)")
cmp(F, 0x75c7f, 0xfac02, 0x75cd9, "cmp edx,0xfac02 (edi=0xfac02 loaded @0x75c7a) -> TKIP: log 0xc5d80 'WLAN_CIPHER_SUITE_TKIP'; group=pairwise[0]=akm[0]=0xfac02, n_pairwise=1, n_akm=1, NO auth check; jne 0x75cd9 -> reject")
cmp(F, 0x75ce7, 0, None, "rejection handler for all 'Unknown UnicastAlgorithm': log 0xc5da0, [S+0x58]=0 (n_ciphers_pairwise=0), [S+0x70]=0, [S+0x48]=0 (privacy), [S+0x38]/[S+0x40]=0 (ie) -> continues to 0x75d83 with empty crypto")
# ---- 0x914a0 ----
F = 0x914a0
cmp(F, 0x91678, 1, None, "cmp dword [rax],1 where rax=[rdi+0x70] (WDI AuthAlgorithm TLV); setne -> [rbx+0x34]=(auth!=WDI_AUTH_ALGO_80211_OPEN) i.e. privacy flag")
cmp(F, 0x916ae, 0, None, "cmp dword [rax],0 where rax=[rdi+0xa0] (1st WDI UnicastCipherAlgorithm); if cipher>0 -> [rbx+0x34]=1 (privacy=1)")
cmp(F, 0x916df, 2, 0x9189d, "test al,2 on [rdi] flags: presence of AdditionalAssociationRequestIE TLV (log 0xcd1d0) -> copy into ctx+0x170/0x178")
cmp(F, 0x91782, 0, 0x91898, "cmp [rdi+0xb0],0 (MulticastCipherAlgorithm count): logging loop only, no validation")
cmp(F, 0x9194f, 0, 0x91963, "cmp [rdi+0x128],0 -> if non-zero call 0x9ad3c (extra connect IEs); no auth compare")
cmp(F, 0x91a24, 1, 0x91a7a, "cmp [rbx+0x48],1 (raw WDI auth==80211_OPEN) -> call 0x76a38 and (if true) 0x2fd1c / 0x2fcb0 @0x91a65/0x91a75 (open-system special path)")
# ---- 0x76910 ----
F = 0x76910
cmp(F, 0x7695a, 0x30, 0x769a4, "cmp al,0x30 -> RSN IE (id 48) found; else 0x7695e cmp al,-0x23 (0xdd WPA vendor IE) + OUI 00:50:f2:01 checks @0x7696c-0x7698a")
cmp(F, 0x76976, 0x50, 0x76990, "OUI check of WPA vendor IE: @0x7696c cmp byte,0; @0x76976 cmp 0x50; @0x76980 cmp 0xf2; @0x7698a cmp 1 -> match at 0x7698e je 0x7699c picks WPA IE")
# ---- 0x77b4c ----
F = 0x77b4c
cmp(F, 0x77c51, 7, None, "shr dl,7; and dl,1 -> MFPR bit of RSN caps -> [rsp+0x68] (feeds [rbx+0x15c] in 0x75968)")
cmp(F, 0x77c54, 6, None, "shr al,6; and al,1 -> MFPC bit -> [rsp+0x60]")
cmp(F, 0x77cb7, 0, 0x77d19, "cmp byte [r15],0 (MFPC)==0 -> exit; 0x77cbd cmp dword [rsi],0; if MFPC && no AKM parsed -> [rsi]=6 @0x77cc2")
# ---- 0x843e8 ----
F = 0x843e8
cmp(F, 0x844ea, 0xfac01, 0x8452c, "lea eax,[rdx-0xfac01]; test eax,0xfffffffb @0x844f0 -> WEP40/WEP104 (0xfac01/0xfac05) device-key path; consumer of S+0x54/+0x58/+0x5c")

F = {"findings": [], "comparisons": C, "functions": [], "files": []}

def FND(claim, ev, conf="high"):
    F["findings"].append({"claim": claim, "evidence": ev, "confidence": conf})

FND("Таблицы WDI: 16 task-записей по 0xa8 с 0xfc4b0 (ASCII-имя по +8, +0x60 parse, +0x68 serialize, +0x78 abort, +0x80 хендлер, +0x88/+0x90 cancel) и 27 set/get-записей по 0x80 с 0xfcf30 (хендлер +0x78); в task-записи +0 u32=1, +4 u32=0xe4400000|id (0x95ab8 сравнивает именно +4). OID_WDI_TASK_CONNECT = запись 0xfc6a8, id 0xe4400006, хендлер +0x80 = 0x1400914a0, cancel +0x88/+0x90 = 0x14008dba0, +0x60=0x1400a3860, +0x68=0x1400a2e90.",
     "дамп 0xfc6a8: +8..'OID_WDI_TASK_CONNECT\\0', [0xfc6a8+4]=0xE4400006, [0xfc6a8+0x80]=0x1400914a0 (file_off 0xfad28; .data VA 0xe4000 file 0xe2600); лог 0xcd090='WDI_OID_TASK_CONNECT' в 0x914a0 (xref 0x91aa1); лог 0xce910='WDI_CANCEL_OID_TASK_CONNECT' в 0x8dba0 (xref 0x8dbbb).", "high")

FND("0x921f0 — хендлер OID_WDI_TASK_SCAN (запись 0xfc600, id 0xe4400004), 0x92d50 — его pre-хендлер WDI_PRE_M4_OID_TASK_SCAN (+0x98 той же записи). В путь connect они НЕ входят. 0x8dba0 = WDI_CANCEL_OID_TASK_CONNECT (+0x88/+0x90 connect-записи), 0x8e100 = WDI_OID_GET_ADAPTER_CAPABILITIES (set/get запись 0xfd2b0, +0x78).",
     "record 0xfc600: 'OID_WDI_TASK_SCAN', +0x80=0x1400921f0, +0x98=0x140092d50; xrefs: 0x92246->0xcce30 'WDI_OID_TASK_SCAN', 0x92d7c->0xce9f0 'WDI_PRE_M4_OID_TASK_SCAN'; xref 0x8e164->0xce050 'WDI_OID_GET_ADAPTER_CAPABILITIES'; record 0xfd2b0 +0x78=0x14008e100.", "high")

FND("Путь вызова: 0x95f60/0x95fe0 -> 0x93a08 (N6WdiHandleOidRequestEx: логи 0xceed0 '==> N6WdiHandleOidRequestEx Oid:0x%x' и 0xceff0 '<== ... Status:0x%x') -> 0x95ab8 (поиск записи по id; task 0xfc4b0 шаг 0xa8 x16, setget 0xfcf30 шаг 0x80 x27) -> 0x95a6c (валидация) -> 0x95b14 (слот по типу: type1 -> adapter+0x198 или +0x6a8 по [rcx+0x8a8], type2 -> adapter+0x398) -> 0x94b00 (копия входа; [slot+0x170]=record @0x94b63) -> 0x95c14 (TLV->struct по дескриптору записи) -> асинхронно через 0x954f0 -> 0x89fb0(callback 0x95860) @0x956b6 -> 0x95860: mov rax,[record+0x80]; call __guard_dispatch_icall (0x1400d3338) @0x959ea, rcx=ctx, rdx=slot -> 0x914a0; внутри 0x914a0 параметры берутся как rdi=[rdx+0x190] (@0x914c9).",
     "0x93a9e call 0x95ab8; 0x93af8 call 0x95a6c; 0x93b12 call 0x95b14; 0x93b50 call 0x94b00; 0x93a55/0x93a8c/0x93b38/0x93b96 call 0xa7a71 (логи); 0x94b63 mov [r8+0x170],r9; 0x94bdd call 0x95c14; 0x956ac lea r8,[rip+0x1ad]=0x140095860; 0x956b6 call 0x89fb0; 0x959d6 mov rax,[rbx+0x170]; 0x959e3 mov rax,[rax+0x80]; 0x959ea call qword ptr [rip+0x3d948] = 0x1400d3338. Листинги subA_93a08.txt, subA_94b00.txt, subA_95a6c_95c14.txt, subA_95ab8_95b44.txt, subA_95710.txt, subA_95860_invoke.txt.", "high")

FND("0x914a0 = IHV_Common_Set_Connect (логи 0xcd090, 0xcd1a0 'privacy %d', 0xcd290 'ProbeResponseFrame or BeaconFrame RSN IE is null.', 0xcd2d0 'connect failed, %#x'). Порядок: (a) @0x91687 0x77044([rdi+0x70]=WDI AuthAlgorithm) -> [rbx+0x38] (nl80211 auth_type), сырое значение дублируется в [rbx+0x48] @0x91692; (b) @0x916a2 0x7708c([rdi+0xa0]=1-й unicast cipher) -> [rbx+0x3c]; privacy [rbx+0x34] @0x9167e/0x916b3; (c) @0x91998 0x76910 (выборка RSN/WPA IE из BSS-IE -> [rbx+0x54], длина [rbx+0x154]); (d) @0x919c0 0x75968 (IHV_Infra_Set_Connect); если вернула !=0 -> 'connect failed, %#x' и статус 0xc0000001; (e) @0x919f8 0x8b260 (ожидание 15 c), при неудаче 0x754c0 (deauth); (f) @0x91a80 0x93bb8 — завершение OID; @0x91a65/0x91a75 0x2fd1c/0x2fcb0 только когда raw auth==1.",
     "subA_914a0.txt (0x914a0-0x91ae1), file_off = rva-0xc00: 0x91687->0x90a87, 0x916a2->0x90aa2, 0x91998->0x90d98, 0x919c0->0x90dc0, 0x919f8->0x90df8, 0x91a80->0x90e80.", "high")

FND("0x77044 (вызывается ТОЛЬКО из 0x91687) переводит WDI_AUTH_ALGORITHM в nl80211 auth_type: 1->0, 2->1, 3->3, 4->0, 6->3, 7->0, 8->4, 9->4, остальное (0,5,10,11,>11)->8 (AUTOMATIC) без лога/ошибки. По офиц. документации WDI_AUTH_ALGORITHM: 0 UNKNOWN, 1 80211_OPEN, 2 80211_SHARED_KEY, 3 WPA, 4 WPA_PSK, 5 WPA_NONE, 6 RSNA, 7 RSNA_PSK, 8 WPA3_ENT_192, 9 WPA3_SAE, 10 OWE, 11 WPA3_ENT — т.е. 8 = WPA3_ENT_192 и 9 = WPA3_SAE (а не 'WPA3/WPA3_PSK'), 10 = OWE.",
     "subA_77044.txt: 0x77044 sub edx,1 je 0x77088; 0x77049 sub 1 je 0x77081; 0x7704e sub 1 je 0x7707a; 0x77053 sub 1 je 0x77088; 0x77058 sub 2 je 0x7707a; 0x7705d sub 1 je 0x77088; 0x77062 sub 1 je 0x77073; 0x77067 cmp edx,1 je 0x77073; 0x7706c mov [rcx],8; 0x77073 mov 4; 0x7707a mov 3; 0x77081 mov 1; 0x77088 and [rcx],0. Raw bytes 83 ea 01 74 3f ... 83 fa 01 74 07 c7 01 08 00 00 00 c3. Docs: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wditypes/ne-wditypes-_wdi_auth_algorithm", "high")

FND("0x7708c (вызовы: 0x916a2 unicast и 0x75afe group cipher) — нормализатор nl80211-селекторов: 1->0xfac01 WEP40, 2->0xfac02 TKIP, 4->0xfac04 CCMP, 5->0xfac05 WEP104, 6->0xfac06 BIP, 8->0xfac08 GCMP, 9->0xfac09, 10->0xfac0a, 11->0xfac0b, 12->0xfac0c, 13->0xfac0d, 0x100->0xfac00, 0x101->0xfac01; иначе [rcx]=0 и лог 0xc6260 '[%s][ERR]Error: Unsupported AlgorithmId %u' @0x77154/0x7715b (jmp 0xa7a71). Т.к. его вход — уже nl80211-коды (4=CCMP), а не WDI_CIPHER_ALGORITHM (в WDI CCMP=3 и 3 отвергается), конверсия WDI->nl80211 происходит раньше, в TLV-парсере OID_WDI_TASK_CONNECT ([rdi+0xa0]).",
     "subA_77044.txt 0x7708c-0x770166: 0x77094 cmp edx,0x100 je 0x77139; 0x770a2 cmp edx,8 je 0x770f0; 0x770a9..0x770c1 cascade -> 0x77160(0xfac01)/0x770e8(0xfac02)/0x770e0(0xfac04)/0x770d5(0xfac05)/0x770ca(0xfac06)/0x770f0(0xfac08); 0x770f8 cascade -> 0xfac09..0xfac0d; 0x7714a and [rcx],0 + lea rcx,0xc6260 + jmp 0xa7a71. WDI_CIPHER_ALGORITHM docs: NONE=0,WEP40=1,TKIP=2,CCMP=3,WEP104=4,BIP=5,GCMP=6...", "high")

FND("0x756ec — построитель auth-IE (вызывается только из 0x75968 @0x75b33, при [rbx+0x154]!=0): по СЫРОМУ WDI auth [rbx+0x48]: 3 WPA -> WPA vendor IE 0xdd + AKM 1; 4 WPA_PSK -> WPA IE + AKM 2; 6 RSNA -> RSN IE 0x30 + AKM 1; 7 RSNA_PSK -> RSN IE + AKM 2; 8/9 -> RSN IE + AKM 2, но при [rbx+0x38]==4 (SAE) байт AKM перезаписывается на 8 @0x75866-0x7586e; mfp==1 ([rbx+0x15c]) -> AKM 6 + caps 0xc0 (@0x75870-0x758ae), иначе caps 0x80. Для 0,1,2,5,10,11 -> лог 0xc5c00 'the auth algo no need fill ie' @0x757a7, memset IE @0x757be, early-exit 0x758c6 без IE и без ошибки.",
     "subA_756ec.txt: 0x75770 mov r8d,[rbx+0x48]; 0x75774..0x7579c switch; 0x757a7 log 0xc5c00; 0x757be call 0xa80c0; 0x757c3 jmp 0x758c6; 0x75866 cmp [rbx+0x38],4; 0x7587a cmove eax,r11d(6); 0x7589c cmp ecx,1. Лог 0xc5bd0 'auth=%d, uni=%d, multi=%d, mfp=%d' @0x75740. Константы IE: [rbp+0x48]=0xac0f00 (OUI 00-0F-AC), [rbp+0x50]=0xf25000 (OUI 00-50-F2) @0x75710/0x75717.", "high")

FND("0x75968 = IHV_Infra_Set_Connect (лог-имя 0xc5c40, xref 0x759f5). Разбирает RSN IE из BSS (0x77b4c @0x75af1 -> group cipher -> 0x7708c @0x75afe), выводит MFP [rbx+0x15c] @0x75b03-0x75b21, вызывает 0x756ec @0x75b33, затем по [rbx+0x3c] (unicast cipher) и [rbx+0x38] (auth) заполняет структуру S=rsp+0x70 (0x170 байт): S+0x30 auth_type, S+0x38/S+0x40 ie/ie_len, S+0x48 privacy, S+0x54 cipher_group, S+0x58 n_ciphers_pairwise, S+0x5c ciphers_pairwise[0], S+0x70 n_akm_suites, S+0x74 akm_suites[0]; затем @0x75dde 0x843e8 (внутр. cfg80211_connect), при ошибке лог 0xc5dd0 '[%s][ERR]%s cfg80211_connect fail. ret %d' @0x75e0e; возврат 0x75968 = код 0x843e8.",
     "subA_75968.txt: 0x759f5 lea r14,[0xc5c40]; 0x75a22 memset S; 0x75af1 call 0x77b4c; 0x75afe call 0x7708c; 0x75b33 call 0x756ec; 0x75b44 mov [rbp-0x60],eax; 0x75bb5 [rbp-0x3c]; 0x75bc3 [rbp-0x38]; 0x75bbb [rbp-0x34]; 0x75bf1 [rbp-0x20]; 0x75bea [rbp-0x1c]; 0x75dc1 lea r8,[rsp+0x70]; 0x75dde call 0x843e8; 0x75e0e call log 0xc5dd0. Отображение: rbp = rsp+0x100 (lea rbp,[rsp-0xf0] до sub rsp,0x1f0), поэтому rbp-0x60 = S+0x30, rbp-0x3c = S+0x54, rbp-0x38=S+0x58, rbp-0x34=S+0x5c, rbp-0x58=S+0x38, rbp-0x50=S+0x40, rbp-0x20=S+0x70, rbp-0x1c=S+0x74 (подтверждается 0x843e8: [rbx+0x20] ssid, [rbx+0x54]/+0x58/+0x5c group/n_pairwise/pairwise).", "high")

FND("ГЛАВНОЕ: WPA2-Enterprise (WDI auth 3 WPA и 6 RSNA -> internal 3 NETWORK_EAP) с unicast CCMP ОТВЕРГАЕТСЯ: 0x75b92 test eax,0xfffffff3 (jne 0x75cdb) и 0x75b9d cmp eax,0xc (je 0x75cdb) пропускают только internal auth in {0 OPEN, 4 SAE, 8 AUTOMATIC}. В 0x75cdb: лог 0xc5da0 '===> Unknown UnicastAlgorithm = %d' @0x75ce2, [S+0x58]=0 (n_ciphers_pairwise=0), [S+0x70]=0, [S+0x48]=0, S+0x38/S+0x40=0, затем всё равно 0x843e8 -> connect с пустой крипто-частью -> ошибка. Тот же запрет бьёт 2 (SHARED_KEY) и др. Для WDI 3/6 с TKIP (0xfac02) проверки auth нет вообще — @0x75c7a-0x75cd4 ставит AKM 0xfac02 (PSK), т.е. enterprise молча становится PSK.",
     "subA_75968.txt: 0x75b8f mov eax,[rbx+0x38]; 0x75b92 test eax,0xfffffff3 (байты a9 f3 ff ff ff); 0x75b97 jne 0x75cdb; 0x75b9d cmp eax,0xc; 0x75ba0 je 0x75cdb; 0x75cdb lea rcx,[0xc5da0]; 0x75ce7 mov [rbp-0x38],edi(0); 0x75cea [rbp-0x20]=0; 0x75ced [rbp-0x48]=0; 0x75cf1 [rbp-0x58]=0; 0x75cf5 [rbp-0x50]=0; TKIP: 0x75c98 [rbp-0x40]=1; 0x75c9b [rbp-0x38]=1; 0x75c9e [rbp-0x20]=1; 0x75ca7 [rbp-0x3c]=0xfac02; 0x75caa [rbp-0x34]=0xfac02; 0x75cad [rbp-0x1c]=0xfac02.", "high")

FND("Ветки по конкретным значениям (итог): 3/6 (WPA/RSNA) + CCMP -> reject; + TKIP -> AKM PSK; 7 (RSNA_PSK) -> internal 0: CCMP ok, AKM 0xfac02 PSK, IE 0xd74b0 (RSN CCMP/CCMP/PSK); 8 (WPA3_ENT_192) и 9 (WPA3_SAE) -> internal 4 SAE: CCMP ok -> лог 0xc5d40 'CCMP with SAE (WPA3-Personal)', S+0x30=4, AKM 0xfac08, mfp=1, IE 0xd74c8 (AKM PSK+SAE, caps 0xc0, AKM6); 10 (OWE) -> internal 8 AUTOMATIC: CCMP ok, AKM 0xfac02 PSK, а 0x756ec для 10 не строит IE ('no need fill ie', буфер IE зануляется) -> OWE/PWE не реализован; 1 OPEN -> CCMP ok, AKM PSK, IE 0xd74b0; 5 WPA_NONE -> как 10; 2 SHARED_KEY + CCMP -> reject; WEP (0xfac01/0xfac05) auth не проверяет вообще.",
     "сводка comparisons[] (rva 0x77044-0x7706c; 0x75774-0x75796; 0x75866; 0x75b03; 0x75b92-0x75c44; 0x75c62/0x75c69/0x75cc8; 0x75c7a); IE-константы 0xd74b0 (len 0x16), 0xd74c8 (0x1c), 0xd74e8 (0x1a) по адресам 0x75c51/0x75c69/0x75cc8.", "high")

FND("Явного отказа 'auth not supported' в connect-пути НЕТ. Поиск по strings_all.json: 'auth not supported'/'unsupported auth' в WDI-части отсутствуют; есть 0xc72e0 '[%s][DBG]Unsupported authentication algorithm (%d)' и 0xc7400 '[%s][ERR]unsupported auth alg %d' — это AP-mode mac80211 handle_auth (строки рядом с 0xc7430 'handle-auth'), не connect. Отказы connect-пути: 0x7708c (cipher, 'Error: Unsupported AlgorithmId %u'), 0x75968 (combo, 'Unknown UnicastAlgorithm = %d'), 0x756ec (нет IE, 'the auth algo no need fill ie').",
     "strings_all.json поиск по 'support'/'auth'; xrefs для 0xc72e0/0xc7400 лежат вне диапазона WDI-хендлеров (mac80211 handle_auth); subA_75968.txt 0x75da0/0x75ce2; subA_77044.txt 0x77154.", "high")

FND("Список поддерживаемых auth/cipher для WDI формируется СТАТИЧЕСКИ: 0x8e100 (WDI_OID_GET_ADAPTER_CAPABILITIES) -> 0x8d6a8 заполняет 0x348-байтную структуру константами ([rbx+0x84]=0xff, +0x88=8, +0x8c=1, +0x98=4, +0x9c=0xd, +0xa4=0x10100, +0xac=0xa, +0x114=0x80 и т.д.) -> 0xa2fc8 (из семейства per-TLV эмиттеров 0xa2fc8-0xa32cc, все зовут общий TLV-writer 0xa47a0) -> копия TLV в ответ (@0x8e1ec-0x8e219). Connect-путь эти списки не читает и не сверяет (проверок по таблице capabilities нет ни в 0x914a0, ни в 0x75968).",
     "subA_8e100.txt: 0x8e186 call 0x8d6a8; 0x8e1ac call 0xa2fc8; 0x8e1d1.. логи 0xce080/0xce0e0. subA_8d6a8.txt: 0x8d71a..0x8d9ce набор mov dword [rbx+imm]. Вызовы 0xa2fc8..0xa32cc: 0x8e100@0x8e1ac, 0x8e3a0@0x8e43b, 0x8e590@0x8e8e7, 0x99d20, 0x9a158, ... (subA_calls.json).", "med")

FND("IE-константы 0x75968 (file 0xd5ab0/0xd5ac8/0xd5ae8): 0xd74b0 = '30 14 01 00 00 0f ac 04 01 00 00 0f ac 04 01 00 00 0f ac 02 00 00' (RSN: group CCMP, pairwise CCMP, AKM PSK); 0xd74c8 = RSN с AKM PSK+SAE(08), caps 0xc0, доп. AKM 6 (len 0x1c); 0xd74e8 = WPA vendor IE 'dd 16 00 50 f2 01 ...' (AKM PSK). Подставляются только если [rbx+0x154]==0 (@0x75c37-0x75c75); иначе в S идёт указатель на [rbx+0x54] (буфер 0x76910/0x756ec).",
     "rdata dump 0xd74b0/0xd74c8/0xd74e8 (rva-0x1a00); 0x75c4a lea rax,[0xd74c8]; 0x75c51 mov [rbp-0x50],0x1c; 0x75c62 lea rax,[0xd74b0]; 0x75c69 0x16; 0x75cc1 lea rax,[0xd74e8]; 0x75cc8 0x1a. subA_75968.txt.", "high")

FND("Вызовы прошивки/нижнего слоя из connect-пути: 0x914a0 -> 0x75968 -> 0x843e8 (внутр. cfg80211_connect-аналог, читает S: ssid S+0x20/0x28, group S+0x54, n_pairwise S+0x58, pairwise S+0x5c, флаг [S+0x110]) -> 0x848e4 -> {0x7ff20, 0x811e4, 0x82528, 0x83d18, 0x84d5c, 0x84d98, 0x8b2e8}; отдельная ветка 0x914a0 только при raw auth==1 (OPEN): 0x76a38 -> 0x2fd1c -> 0x2fcb0 (@0x91a24-0x91a75). Слой прошивочных команд идентифицируется строками rwnx_msg_tx.c: 'rwnx_send_msg' 0xa9280, 'rwnx_send_scan_req' 0xa9b70, 'rwnx_send_sta_add' 0xa9810, 'rwnx_send_key_add' 0xa94c0, 'rwnx_send_add_if' 0xa9400 (имена используются в лог/assert-таблицах, прямых rip-xref нет). При ошибке: лог 0xcd2d0 'connect failed, %#x' @0x919df и статус 0xc0000001 → 0x93bb8.",
     "subA_843e8.txt: 0x84427 mov rdx,[rbx+0x20]; 0x84589 mov r8,[rbx+0x28]; 0x844f7/0x8451c/0x84529 — S+0x54/+0x58/+0x5c; 0x845c8 call 0x848e4; 0x845dc call [0xd3338] (indirect cfg80211 op). subA_914a0.txt: 0x91a24 cmp [rbx+0x48],1; 0x91a2d call 0x76a38; 0x91a65 call 0x2fd1c; 0x91a75 call 0x2fcb0. subA_calls.json: 848e4 callees = 7ff20, 811e4, 82528, 83d18, 84d5c, 84d98, 8b2c8.", "med")

FND("0x76910 — экстрактор RSN/WPA IE из буфера IE, переданного в OID (вызывается только из 0x914a0 @0x91998): идёт по TLV с offset 0xc, ищет EID 0x30 (RSN, @0x7695a) либо 0xdd с OUI 00:50:F2:01 (@0x7695e-0x7698e), копирует содержимое в [rbx+0x54], длину в [rbx+0x154]; если не нашёл — [rbx+0x154]=0 и 0x75968 синтезирует IE из 0xd74b0/0xd74c8. Если в OID нет ни одного источника IE — лог 0xcd290 'ProbeResponseFrame or BeaconFrame RSN IE is null.' @0x919ab и статус 0xc0000001.",
     "subA_76910.txt: 0x7695a cmp al,0x30 je 0x769a4; 0x7695e cmp al,-0x23; 0x7696c..0x7698a OUI 00:50:f2:01; 0x769a7 lea eax,[r8+2]; 0x769b1 mov [rbx],eax; 0x769b3 call 0xa81c0 (memcpy). subA_914a0.txt: 0x91963..0x919b2.", "high")

FND("0x77b4c — парсер RSN IE из BSS (вызовы: 0x75968@0x75af1 и 0x9a158@0x9a233): EID 0x30, version=1, OUI 00:0f:ac (@0x77b9e-0x77bc6), group cipher -> 0x77ad0 (identity-таблица индексов 1..13), pairwise/AKM, MFPC (бит 6) -> [rsp+0x60], MFPR (бит 7) -> [rsp+0x68] @0x77c4f-0x77c5f; если MFPC и AKM пуст -> AKM=6 @0x77cb7-0x77cc8. 0x77ad0: 1->1,2->2,4->4,5->5,6->6,8->8,9->9,10->10,11->11,12->12,13->13, иначе default @0x77b30.",
     "subA_77b4c.txt (0x77b4c-0x77d32), subA_77ad0.txt: 0x77c51 shr dl,7; 0x77c54 shr al,6; 0x77c5c mov [r15],al; 0x77c5f mov [rbp],dl; 0x77cb7 cmp byte [r15],0; 0x77cbd cmp [rsi],0; 0x77cc2 mov dword [rsi],6.", "high")

FND("0x914a0 использует только ПЕРВОЕ значение auth ([rdi+0x70] -> u32 @0x91685) и ПЕРВЫЙ unicast cipher ([rdi+0xa0] -> u32 @0x916a0); multicast-список ([rdi+0xb0] count, [rdi+0xb8] ptr) только логируется циклом @0x91782-0x91898; SSID ([rdi+0x20]/[rdi+0x30]) копируется в ctx+1 @0x9189d-0x918b8. Никакой проверки 'поддерживается ли auth/cipher' по списку возможностей нет.",
     "subA_914a0.txt: 0x91681-0x916a2; 0x916dd-0x916f1; 0x91782-0x91898; 0x9189d-0x918b8; 0x918d3-0x91950.", "high")

FND("Побочный факт: в драйвере есть полноценный порт nl80211/mac80211 (строки 'cfg80211_sme_rx_auth' 0xc91b0, 'ieee80211_hw_check(...)' 0xbdfb0, 'rwnx_ops_connect'-подобные rwnx_ops_* в 0xa8470-0xa8cf0), и таблица дефолтных cipher-схем mac80211 в 0x38470 (0xfac04,0xfac0a,0xfac02,0xfac08,0xfac09,0xfac01,0xfac05[,0xfac06,0xfac0d,0xfac0b,0xfac0c]) — это не connect-трансляция WDI, а инициализация mac80211 (рядом assert '!ieee80211_cs_list_valid(...)' 0xbe100 @0x38390).",
     "0x38470-0x384bf mov dword [rax+N],0xfac0x; xref 0x38390->0xbe100; 0x37edf->0xbdbb0 (mac80211_windows\\main.c); subA_calls.json (0x383xx вне .pdata).", "med")

F["files"] = [
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_auth_connect.json",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_914a0.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_75968.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_756ec.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_77044.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_76910.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_77b4c.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_77ad0.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_76fa4.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_754c0.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_76a38.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_8b260.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_843e8.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_8d6a8.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_8e100.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_8dba0.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_93a08.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_94b00.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_95a6c_95c14.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_95ab8_95b44.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_95710.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_95860_invoke.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_9ad3c.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_calls.json",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_graph.py",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subA_make_json.py",
]

def FN(beg, end, role):
    F["functions"].append({"begin": "0x%x" % beg, "end": "0x%x" % end, "role": role})

FN(0x93a08, 0x93bb6, "N6WdiHandleOidRequestEx: диспетчер WDI OID; lookup 0x95ab8, проверки 0x95a6c/0x95b14, 0x94b00, завершение 0x93bb8/0x951f4; логи 0xceed0/0xcef00/0xceff0")
FN(0x95ab8, 0x95b12, "linear lookup записи по id: task 0xfc4b0 (16 x 0xa8, поле +4), set/get 0xfcf30 (27 x 0x80)")
FN(0x95a6c, 0x95ab5, "валидация запроса (r8d==1 && [rdx+0x7c]!=0 && [rcx+0x1c]!=0) — лог 0xd0370 'Command %s Not Execute'")
FN(0x95b14, 0x95b42, "выбор слота запроса: type1 -> adapter+0x198 (или +0x6a8 если [rcx+0x8a8]), type2 -> adapter+0x398")
FN(0x94b00, 0x94c7f, "подготовка слота: копия входа, [slot+0x170]=record (0x94b63), 0x95c14 (TLV->struct); статусы 0xc000009a / 0xc0000184")
FN(0x95c14, 0x95f5c, "разбор/валидация TLVs OID по дескриптору записи (+0x60/+0x68/+0x70), memset 0x348, копия TLV-блока")
FN(0x954f0, 0x95709, "постановка асинхронного вызова хендлера: 0x89fb0(callback=0x95860) @0x956b6/0x956e5")
FN(0x95860, 0x95a69, "invoke хендлера записи: rax=[record+0x80]; rcx=ctx, rdx=slot; call __guard_dispatch_icall(0x1400d3338) @0x959ea -> для connect 0x914a0")
FN(0x95710, 0x9585c, "invoke abort-хендлера (+0x78) — у connect-записи +0x78=0; путь не используется")
FN(0x914a0, 0x91ae1, "IHV_Common_Set_Connect: хендлер OID_WDI_TASK_CONNECT (0xe4400006). 0x77044/0x7708c трансляция, 0x76910 IE, 0x75968, 0x8b260/0x754c0, 0x93bb8")
FN(0x77044, 0x7708b, "WDI_AUTH_ALGORITHM -> nl80211 auth_type: {1,4,7}->0, 2->1, {3,6}->3, {8,9}->4, default->8")
FN(0x7708c, 0x770166, "cipher-нормализатор nl80211: n -> 0xfac00|n (1..13, 0x100, 0x101); иначе 0 + лог 'Error: Unsupported AlgorithmId %u'")
FN(0x76910, 0x769c8, "поиск RSN IE (0x30) / WPA IE (0xdd 00:50:f2:01) в буфере IE из OID; копия в [rbx+0x54], длина [rbx+0x154]")
FN(0x75968, 0x75e75, "IHV_Infra_Set_Connect: RSN IE parse -> MFP -> 0x756ec -> выбор ciphers/AKM по [rbx+0x38]/[rbx+0x3c] -> 0x843e8 -> лог 0xc5dd0")
FN(0x756ec, 0x758d5, "построитель auth IE (WPA 0xdd / RSN 0x30, AKM 1/2/8/6) по СЫРОМУ WDI auth [rbx+0x48]; для 0,1,2,5,10,11 -> 'the auth algo no need fill ie' + memset IE")
FN(0x77b4c, 0x77d32, "парсер RSN IE из BSS: group/pairwise/AKM, MFPC/MFPR; AKM=6 если MFPC и AKM пусто")
FN(0x77ad0, 0x77b4b, "таблица nl80211 cipher-индексов (identity; 13->0xc, >13 -> default)")
FN(0x76fa4, 0x770043, "подбор OUI/cipher селектора для 0x756ec; вызывает 0xa81c0")
FN(0x843e8, 0x8461c, "внутренний cfg80211_connect: проверки, копия ssid, WEP-key путь, 0x848e4 send")
FN(0x848e4, 0x84c3c, "send connect request: 0x7ff20, 0x811e4, 0x82528, 0x83d18, 0x84d5c, 0x84d98")
FN(0x2fd1c, 0x2fd45, "вызывается из 0x914a0 @0x91a65 только при raw auth==1 (OPEN); firmware/peer-объект [rsi+0x48950]")
FN(0x2fcb0, 0x2fd1a, "вызывается из 0x914a0 @0x91a75 при raw auth==1 (OPEN) после успеха 0x2fd1c")
FN(0x76a38, 0x76a5a, "проверка состояния (adapter+0x48958 -> +0x3b0 -> +0x230 -> +0x120 != 0); гейт для 0x2fd1c/0x2fcb0")
FN(0x8b260, 0x8b2c7, "ожидание события 15 c (imul edx,0xff676980; [0xd3288], [0xd3300]); при ошибке лог 0xcb480 'Wait for event failed'")
FN(0x754c0, 0x755cf, "deauth при неудаче ожидания/connect: 0x7543c + 0x8461c(r8d=3), лог 0xc5e00 'ops->deauth faile!'")
FN(0x7543c, 0x754be, "сброс состояния деаута (adapter+0x7d6918/0x7d6930/0x7d6938)")
FN(0x921f0, 0x927b5, "WDI_OID_TASK_SCAN handler (НЕ connect): лог 0xcce30, 0x9270b 'ihv scan failed'")
FN(0x92d50, 0x92dd4, "WDI_PRE_M4_OID_TASK_SCAN (pre-handler TASK_SCAN, +0x98 записи 0xfc600)")
FN(0x8dba0, 0x8dc2d, "WDI_CANCEL_OID_TASK_CONNECT (+0x88/+0x90 записи 0xfc6a8): 0x754c0 + 0x93bb8")
FN(0x8e100, 0x8e2ba, "WDI_OID_GET_ADAPTER_CAPABILITIES: 0x8d6a8 (caps const) -> 0xa2fc8 (TLV-emit 0xa47a0) -> копия в ответ")
FN(0x8d6a8, 0x8db96, "заполнение структуры capabilities (0x348 байт) константами")
FN(0x95b44, 0x95c12, "WDI message cleanup helper (логи 0xc4760/0xcf550)")
FN(0x9ad3c, 0x9b041, "вызывается из 0x914a0 @0x9195e при [rdi+0x128]!=0: доп. IE connect; сравнений auth нет")
FN(0x8a13c, 0x8a15c, "memcpy (rcx=dst, rdx=src, r8=len)")
FN(0xa80c0, 0xa80ff, "memset (rcx=dst, edx=val, r8=len)")

json.dump(F, open(OUT + "/subA_auth_connect.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("findings", len(F["findings"]), "comparisons", len(C), "functions", len(F["functions"]), "files", len(F["files"]))
