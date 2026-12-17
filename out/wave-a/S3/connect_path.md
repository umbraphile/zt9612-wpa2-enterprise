# S3 — путь connect/auth в usbwifi_ndis650.sys (x64, sha256 b2c49fb3…34f4) — РЕД. 2 (исправлено по замечаниям воркера)

RVA от ImageBase 0x140000000; file_off = RVA−0xc00 (.text), RVA−0x1a00 (.rdata/.data).
Проверено llvm-objdump; полный дисасм — `evidence/text_disasm.txt`, `.pdata` — `evidence/functions.tsv`.
Динамика: `out/wave-b/DYNAMIC-FACTS.md` (установленный драйвер = тот же бинарник, sha256 совпал).

## 0. Исправления к ред. 1 (важно)
1. Счётчики массивов capability = **22/22/3**, не 6/6/3. `0x8d714 mov r12d,1`; `0x8d75a lea r8d,[r12+0x15]` (=0x16=22); `0x8d789 lea r11d,[r12+2]` (=3); `0x8d832 mov [rbx+0xc0],r8d`; `0x8d840 mov [rbx+0xd8],r8d`; `0x8d847 mov [rbx+0xf0],r11d`.
2. Пары 22 (0xfc090 и 0xfc140 идентичны; file 0xfa690/0xfa740): `(1,0),(7,4),(1,1),(2,1),(1,5),(2,5),(1,0x101),(2,0x101),(3,2),(4,2),(6,2),(7,2),(3,4),(4,4),(6,4),(0x80000001,1),(0x80000001,5),(0x80000001,2),(0x80000001,4),(0x80000010,0x80000010),(0x80000011,0x80000010),(9,4)`. mgmt `0xfc1f0` (file 0xfa7f0): `(7,6),(6,6),(9,6)`.
3. Расхождения с netsh НЕТ: 22 пары + (9,6) в mgmt + IHV-пары 0x80000001/0x80000010/0x80000011 = ровно список netsh («WPA2-Enterprise CCMP», «WPA-Enterprise CCMP», «WPA3-Personal CCMP», 6× Vendor defined). WPA2-Enterprise заявлен; отсутствуют WPA3-Enterprise 192-bit/ENT, OWE, CCMP-256, GCMP-256, BIP-GMAC-256 — тоже совпадает.
4. `0x8d7bd mov byte [rbx+0x47],r14b` — это НЕ SAE, а поле «cannot support Miracast Sink» (0 = поддерживается). SAE-флаг задаётся в `0x8d779 mov byte [rbx+0x4a],r12b` (=1): при естественном выравнивании WDI_TLV_INTERFACE_CAPABILITIES (payload с caps+0x14): +0x2c BT coexist → caps+0x40 (driver пишет dword 0 @0x8d7b9), +0x33 Miracast sink → caps+0x47 (0), +0x36 SAE → caps+0x4a (1). Упакованная раскладка не объясняет записи по 0x40/0x4a. **SAEAuthenticationSupported = 1.**
5. `0x77044` (проверено по байтам 83 ea 01 / 83 ea 02 / 83 fa 01): 1→0, 2→1, 3→3, 4→0, 6→3, 7→0, 8→4, 9→4, **10→8**, 11→8, >11→8. Вариант «10→4» неверен: кумулятивная сумма вычитаний = 8, для 10 edx=2≠1 → `mov dword [rcx],8`.

## 1. Диспетчер WDI-команд (перепроверено)
| группа | база | stride | записей | поля |
|---|---|---|---|---|
| task | 0xfc4b0 | 0xa8 | 16 | +0 u32 type=1, +4 u32 id (0xe4400000\|id), +8 имя, +0x60/0x68 ptr, +0x78 доп., +0x80 handler, +0x88/+0x90 cancel, +0x98 pre-handler |
| set/get | 0xfcf30 | 0x80 | 27 | +0 u32 type=2, +4 u32 id, +8 имя, +0x60 ptr1, +0x68 ptr2, +0x70 size, +0x78 handler |

`OID_WDI_TASK_CONNECT` = запись 0xfc6a8 (file 0xfa6a8), id 0xe4400006, handler `[0xfc6a8+0x80]=[0xfc728]=0x1400914a0`; след. запись RESET с 0xfc750.
Поиск по id 0x95ab8..0x95b13: `0x95ac6 cmp r9d,[r8]` (r8=0xfc4b4, шаг 0xa8, 16), `0x95ae0 cmp r9d,[rcx]` (rcx=0xfcf34, шаг 0x80, 27). Диспетчер 0x93a08:
```
0x93a66 mov r8d,[rdi+4]; cmp r8d,0xc; je 0x93a9b
0x93a9b mov ecx,[rdi+0x20]; 0x93a9e call 0x95ab8
0x93af8 call 0x95a6c ; 0x93b12 call 0x95b14 ; 0x93b50 call 0x94b00 ([ctx+0x170]=record @0x94b63)
0x94bdd call 0x95c14 (TLV parse) ; async 0x954f0 -> callback 0x95860
0x959d6 mov rax,[rbx+0x170]; 0x959e3 mov rax,[rax+0x80]; 0x959ea call __guard_dispatch_icall -> 0x914a0
```
`OID_WDI_TASK_CONNECT_BY_BSS_ENTRY` в бинаре отсутствует (0 вхождений).

## 2. TASK_CONNECT 0x914a0 (pdata 0x914a0–0x91ae1)
- 0x91687 call 0x77044: `[rdi+0x70]` (WDI auth) → `[rbx+0x38]`; 0x91692 `[rbx+0x48]=eax` (сырой auth).
- 0x916a2 call 0x7708c: `[rdi+0xa0]` (unicast cipher) → `[rbx+0x3c]`.
- 0x91963..0x919b7: выбор IE: если [r14]&1 и [r14+0x10]!=0 → src=[r14+0x18]; иначе если [r14]&2 и [r14+0x28]!=0 → src=[r14+0x30]; иначе лог 0xcd290 «ProbeResponseFrame or BeaconFrame RSN IE is null.» и `r12d=0xc0000001` (но вызов 0x75968 всё равно происходит). 0x91998 `call 0x76910` (копия RSN/WPA IE в `[rbx+0x54]`, длина `[rbx+0x154]`).
- 0x919c0 `call 0x75968`; 0x919c5 test eax: если !=0 → лог 0xcd2d0 «connect failed, %#x» + r12d=0xc0000001 → 0x91a7a; если 0 → 0x919ec ожидание события 0x8b260 (15 c): таймаут → 0x754c0 deauth, r12d=0xc0000001; успех → 0x91a24 (ветка raw auth==1 USB speed) → 0x91a80 `call 0x93bb8` (завершение OID со статусом r12d).

## 3. Маппинг 0x77044 (WDI_AUTH_ALGORITHM → nl80211 auth_type)
1→0(OPEN), 2→1(SHARED), 3→3(NETWORK_EAP), 4→0, 5→8, 6→3(NETWORK_EAP), 7→0, 8(WPA3_ENT_192)→4(SAE), 9(WPA3_SAE)→4(SAE), 10(OWE)→8, 11(WPA3_ENT)→8, >11→8.
Enum (dot11wificxtypes.h, MS docs): 0 UNKNOWN, 1 80211_OPEN, 2 80211_SHARED_KEY, 3 WPA, 4 WPA_PSK, 5 WPA_NONE, 6 RSNA, 7 RSNA_PSK, 8 WPA3_ENT_192, 9 WPA3_SAE, 10 OWE, 11 WPA3_ENT; IHV 0x80000000..0xffffffff.

## 4. 0x75968 (IHV_Infra_Set_Connect) — карта полей
rbp = S+0x90, где S=rsp+0x70 (0x170 байт, memset @0x75a22). Поля:
`[rbp-0x60]=S+0x30` auth_type (ставится = `[rbx+0x38]` @0x75b44); `[rbp-0x58]/[rbp-0x50]=S+0x38/S+0x40` IE ptr/len; `[rbp-0x48]=S+0x48` privacy (`setne` от `[rbx+0x34]` @0x75b4a-0x75b5d); `[rbp-0x44]=S+0x4c` MFP-поле (0/2 из `[rsp+0x51]` @0x75c12-0x75c1d; =1 в SAE-ветке @0x75c0c); `[rbp-0x3c]=S+0x54` cipher_group; `[rbp-0x38]=S+0x58` n_pairwise; `[rbp-0x34]=S+0x5c` pairwise[0]; `[rbp-0x20]=S+0x70` n_akm_suites; `[rbp-0x1c]=S+0x74` akm[0].

Поток:
```
0x75af1 call 0x77b4c        ; RSN IE BSS -> group, pairwise, AKM, MFPC/MFPR ([rsp+0x50]/[rsp+0x51])
0x75afe call 0x7708c        ; group cipher selector
0x75b03..0x75b21            ; mfp: auth==4 -> [rbx+0x15c]=1; иначе по MFPC -> 0/2/1
0x75b33 call 0x756ec        ; построить RSN/WPA IE (raw [rbx+0x48])
0x75b38 mov eax,[rbx+0x38]; 0x75b44 mov [rbp-0x60],eax   ; S+0x30 auth_type = internal auth
0x75b4a..0x75b5d            ; [rbp-0x48]=privacy
0x75b6c mov edx,[rbx+0x3c]; lea eax,[rdx-0xfac01]; test eax,0xfffffffb; je 0x75cfe  ; WEP40/WEP104 -> WEP-ветка
0x75b80 mov r15d,0xfac04 ; cmp edx,r15d ; jne 0x75c7a      ; CCMP?
0x75b8f mov eax,[rbx+0x38] ; test eax,0xfffffff3 ; jne 0x75cdb ; cmp eax,0xc ; je 0x75cdb
0x75ba6..0x75bad log 0xc5d20 "===> WLAN_CIPHER_SUITE_CCMP"
0x75bb2 mov eax,[rbx+0x40]; mov [rbp-0x3c],eax             ; cipher_group = [rbx+0x40]
0x75bb8 mov eax,[rbx+0x38]; mov [rbp-0x34],r15d (0xfac04) ; pairwise[0]=CCMP
0x75bbf lea r15d,[rdi+1] (rdi=0 @0x75b42 -> r15d=1)
0x75bc3 mov [rbp-0x38],r15d (n_pairwise=1) ; 0x75bc7 mov byte [rbp+0x29],dil
0x75bcb test eax,0xfffffff7 ; je 0x75bf7                   ; auth 0/8 -> PSK
0x75bd2 cmp eax,4 ; jne 0x75c20                            ; auth 4 -> SAE-блок
0x75bd7 log 0xc5d40 "CCMP with SAE (WPA3-Personal)" ; 0x75be3 [rbp-0x60]=4 ; 0x75bea [rbp-0x1c]=0xfac08 ; 0x75bf1 [rbp-0x20]=1 ; jmp 0x75c0c
0x75bf7 mov edi,0xfac02 ; [rbp-0x20]=1 ; [rbp-0x1c]=0xfac02 ; xor edi,edi ; MFP-поле -> 0x75c0c/0x75c12
0x75c20 mov eax,[rbx+0x154]; test; je 0x75c37; иначе S+0x38=[rbx+0x54], S+0x40=len -> 0x75d83
0x75c37 eax=[rbx+0x38]; test eax,0xfffffff7; je 0x75c62 (IE 0xd74b0 len 0x16); cmp eax,4; jne 0x75d83; (IE 0xd74c8 len 0x1c)
0x75c7a mov edi,0xfac02; cmp edx,edi; jne 0x75cd9; TKIP-ветка: [rbp-0x60]=0, AKM 0xfac02, IE 0xd74e8
0x75cdb log 0xc5da0 "===> Unknown UnicastAlgorithm = %d"; [rbp-0x38]=0;[rbp-0x20]=0;[rbp-0x48]=0;[rbp-0x58]=0;[rbp-0x50]=0 -> 0x75d83
0x75d83..0x75dde KeAcquireSpinLock, call 0x843e8 (cfg80211_connect-аналог), лог 0xc5dd0 при ошибке, KeReleaseSpinLock, ret
```
`0x756ec` (IE-билдер, вызывается только из 0x75968 @0x75b33): raw auth `[rbx+0x48]`: 3→WPA IE AKM1; 4→WPA IE AKM2; 6→RSN IE AKM1; 7→RSN IE AKM2; 8/9→RSN IE AKM2; `0x75866 cmp [rbx+0x38],4` → AKM=8 (SAE); иначе `0x75870 cmp [rbx+0x15c],1` → cmove AKM=6 (802.1X-SHA256); при `[rbx+0x15c]!=0` дописывает второй AKM 6 и caps 0xc0 (`0x75889..0x758ae`). Для 0,1,2,5,10,11 → 0x757a7 лог 0xc5c00 + memset + early exit 0x758c6.

## 5. Capabilities (0x8e100 → 0x8d6a8): исправленная картина
- 0x8e100: memset 0x348, call 0x8d6a8 @0x8e186, сериализация 0xa2fc8 @0x8e1ac.
- Указатели/счётчики: 0x8d766 `lea rcx,0xfc090` (unicast, count 22 @0x8d832→[caps+0xc0], ptr @0x8d839→[caps+0xc8]); 0x8d772 `lea rdx,0xfc140` (multicast data, count 22 @0x8d840→[caps+0xd8], ptr @0x8d7c8→[caps+0xe0]); 0x8d7ad `lea rax,0xfc1f0` (mgmt, count 3 @0x8d847→[caps+0xf0], ptr @0x8d7cf→[caps+0xf8]).
- Сырые пары — см. §0. WPA/WPA2-Enterprise (3,2),(6,2),(3,4),(6,4) и WPA3-Personal (9,4) присутствуют; WPA3-Ent_192(8)/WPA3_ENT(11)/OWE(10) и 256-bit ciphers отсутствуют. Полное соответствие netsh.
- WDI_TLV_INTERFACE_CAPABILITIES (payload с caps+0x14; 0x8d6a8): MTU [0x14]=0x5dc; mcast size [0x18]=0x20; backfill word [0x1c]=8; MAC memcpy [0x1e] 6 байт; max tx/rx [0x24]/[0x28]=0xd2f0; radio/PLR/FLR/action и т.д. [0x2c]/[0x30]=0x01010101; ant div/eCSA word [0x34]=0; BT coexist dword [0x40]=0; FT/Mu-MiMo/Miracast sink: byte [0x47]=0 (Miracast sink=0 «supported»); **SAE byte [0x4a]=1 @0x8d779**; MBO/beacon report не заданы (0). SAE-флаг — единственное место SAE в capability TLV; в WDI_TLV_STATION_CAPABILITIES поля SAE нет (там MFP capable: QoS/FIPS/MFP [0xa4]=0x00010100 → MFP=1).
- `WDI_TLV_AUTH_ALGO_LIST` (0xdc6e0) и `WDI_TLV_CONNECTION_SETTINGS` (0xde688) имеют xref только в мёртвом резолвере имён 0xa54a0; `OID_WDI_TASK_CONNECT_BY_BSS_ENTRY` нет.

## 6. 802.1X / EAPOL / port auth
- `eapol_1_4..eapol_group_2_2` (0xd5948..0xd5998) — имена таблицы типов кадров статистики 0xe4bc0 (пары {u64 val; u64 name_ptr}: 0x10→eapol_1_4 … 0x15→eapol_group_2_2); qword-указатели в .data (см. oid_map.json data_refs), rip-rel xref нет. Не 802.1X.
- `0x775ac–0x77664` («set control port failed authorized %d» 0xc6550): 0xa0-байтный запрос (memset; [+0x10]=2, [+0x14]=authorized?2:0), ops `[adapter+0x48948]->[+0x88]` через 0x1400d3338. Вызовы: 0x8f6a8 (ADD_CIPHER_KEYS), 0x7a5ed, 0x7bb89, 0x7bd58, 0x7d19a.
- 802.1X/EAPOL-протокола в драйвере нет (NdisRequest/OID_802_11_* отсутствуют); 4-way делает ОС, ключи приходят через ADD_CIPHER_KEYS. Для WPA2-Ent драйверу достаточно (a) AKM 0xfac01 в connect-параметрах, (b) корректного RSN IE (есть в 0x756ec), (c) CCMP-ключа (есть).

## 7. Ключи 0x8eb30 → 0x77168
0x8eb30 парсит [rdx+0x190], null → лог 0xcdac0 «ParseWdiAddCipherkey FAIL!!» + return 0; BIP key len!=0x10 → 0xc0010015; 0x8f6d2 call 0x77168.
0x77168: 1,5,0x101→WEP (0x77f58); 2→TKIP (0x77d34); 4→CCMP (0x77e40, лог 0xc6530); 6,8,9,0xA,0xB,0xC,0xD → 0x771e1 (return 0 без установки). DELETE_CIPHER_KEYS 0x901d0 — логирующая заглушка (`xor eax,eax; ret`).

## 8. SAE-путь (подробно — в subB_sae.json)
- Handler OID_WDI_SET_SAE_AUTH_PARAMS id 0x87, запись 0xfdbb0, handler [0xfdbb0+0x78]=[0xfdc28]=0x140090e80; TLV-схема 0xdb7a8 (size 0x88): 0x14f REQUEST_TYPE→+0xc; 0x150 COMMIT_REQUEST→+0x10 (подтаблица 0xd9610: 0x152 GROUP→+4, 0x153 SCALAR→+0x18/0x20, 0x154 ELEMENT→+0x30/0x38, 0x155 TOKEN→+0x48/0x50); 0x151 CONFIRM_REQUEST→+0x60 (0x156 SEND_CONFIRM→+0, 0x157 CONFIRM→+8/0x10); 0x14c STATUS→+0x80.
- 0x90f05: ecx=[rdi+0xc]: 0→0x91112 (commit), 1→0x9108a (confirm), 2→0x9103b (лог 0xceac0 + 0xc0000001), 3→0x90fe9 (лог 0xceb00, статус 0), >3 (включая 4=H2E) → лог 0xceb30 + 0xc000000d.
- commit: 0x9114c.. switch group 19/20/21 (лимиты scalar/element 0x42/0x85, 0x80/0x100, 0xc0/0x180), иначе 0xcea60 «Unsupported GroupID». Буфер: alloc 0x894cc(tag 0xcea10)+0x897b8 → [adapter+0x7d6948]/len +0x7d6950; sync KeSetEvent +0x7d6918 / spinlock +0x7d6938 / flag +0x7d6930; 0x7543c «SAESemaphore released».
- Входящие: 0x5b900→(fc&0xf0)==0xb0→0x58ba4 @0x5ba96 («SAE peer confirmed» при alg==3, trans==2)→0x7f85c→0x8520c (FSM транзакций, лог 0xc91f0, результаты +0x7d6958.., индикация 0x75098); 0x7e754 ждёт событие 0x8b260 (10 c) и отдаёт буфер в ops+0x138.
- Что мешает реальному SAE-connect: capability ему НЕ мешают — пара (9,4) в списке есть (netsh «WPA3-Personal CCMP»), SAE flag=1; connect-трансляция: 9→internal 4; 0x75968 CCMP+auth4 → S+0x30=4, AKM 0xfac08, n_akm=1, IE 0xd74c8 (или BSS IE); 0x756ec для raw 9 строит RSN IE с AKM 8. Ограничения: handler отвергает H2E (тип 4) и группы вне {19,20,21}; в wave-b живой SAE-connect не проверялся, так что причина жалобы владельца на WPA3 статикой не подтверждена (возможные кандидаты: H2E-only AP, firmware/ops, ошибки вне WDI-трансляции).
- Если AP только H2E (обязателен для WPA3 с 2020) — текущий handler 0x90e80 его не примет (return 0xc000000d); это главный кандидат блокировки WPA3-Personal.

## 9. Ответы на вопросы B/C (patch и поведение 0x843e8)
### B) Патч WPA2-Enterprise (verify-ready, см. patch_targets.json)
Путь до 0x75968 при WPA2-Ent (WDI auth=6 RSNA, cipher=4 CCMP): 0x914a0 → 0x77044 (6→3) → `[rbx+0x38]=3` → 0x75b38 `[rbp-0x60]=3` (S+0x30 auth_type=3), `[rbx+0x48]=6` (raw) → 0x75b6c: cipher 0xfac04 проходит WEP-фильтр → 0x75b80 равняется CCMP → 0x75b8f eax=3 → 0x75b92 `test 3,0xfffffff3` = 3≠0 → 0x75b97 jne → 0x75cdb reject. Да, `[rbx+0x38]=3` реально приходит в 0x75968.
Патч (2 места, без изменения размера файла):
- **T1** rva 0x75b97, file 0x74f97, 6 байт: `0f 85 3e 01 00 00` → `0f 85 e9 24 03 00` (`jne 0x75cdb` → `jne 0xa8086`).
- **T2** cave rva 0xa8086, file 0xa7486, 42/58 байт int3-паддинга 0xa8086..0xa80c0 (функция-джмп 0xa8080..0xa8086, след. функция 0xa80c0; свободно 16 CC):
  `83 f8 03` cmp eax,3; `0f 85 4c dc fc ff` jne 0x75cdb; `8a 44 24 51` mov al,[rsp+0x51]; `f6 d8` neg al; `19 c9` sbb ecx,ecx; `83 e1 02` and ecx,2; `89 4d bc` mov [rbp-0x44],ecx; `c7 45 e4 01 ac 0f 00` mov dword [rbp-0x1c],0xfac01; `c7 45 e0 01 00 00 00` mov dword [rbp-0x20],1; `e9 02 db fc ff` jmp 0x75bb2.
  Что делает: auth=3 (EAP) → AKM-селектор 0xfac01 (00-0f-ac-01), n_akm=1, MFP-поле S+0x4c как в PSK-ветке; S+0x30 auth_type=3 уже выставлен; возврат в 0x75bb2 продолжает CCMP-ветку (pairwise CCMP, n_pairwise=1, IE из BSS [rbx+0x154]!=0 в 0x75c20..0x75c32), 0x75bcb/0x75bd2 для eax=3 уводит в 0x75c20 (AKM не перетирается). Проверено: пропатченная копия в scratch дизассемблируется корректно (0xa8086 cmp eax,3 / jne 0x75cdb / ... / jmp 0x75bb2; 0x75b97 jne 0xa8086).
  Ограничения: (i) при `[rbx+0x154]==0` ветка 0x75c37 не назначит IE для auth=3 (но такой OID и так получает r12=0xc0000001 на 0x9199f); (ii) TKIP-Enterprise (0x75c7a) не исправлен; (iii) нужен RSN IE от BSS в OID; (iv) подпись драйвера станет недействительной. Адресная арифметика rel32 проверена (jne 0xfffcdc4c, jmp 0xfffcdb02).

### C) Почему падает и где статус
0x843e8 не валидирует n_akm/S+0x70 или AKM: он читает SSID (S+0x20/+0x28), cipher_group/n_pairwise/pairwise (S+0x54/+0x58/+0x5c), копирует S в буфер 0x1a8 (0x848e4) либо вызывает ops->connect через 0x1400d3338; при ошибке ops/0x848e4 возвращает netlink-код (<0), иначе 0 (успех/постановка в очередь). Для reject-пути S остаётся с auth_type=0, group=0, n_pairwise=0, n_akm=0, IE=0 → 0x843e8/0x848e4 принимает запрос, но ассоциация/крипто-согласование ниже (mac80211/прошивка) не могут состояться → асинхронный обрыв; WLAN-AutoConfig пишет 8002 «Драйвер отключен при согласовании параметров сети» до 11001/12011. WDI-статус: 0x914a0 возвращает 0xc0000001 при синхронной ошибке 0x75968 (0x919c5..0x919e7) или таймауте 15 c ожидания 0x8b260 (0x919f8..0x91a21), и завершает OID через 0x93bb8 (0x91a80) с этим статусом; при «успехе» 0x75968 — ждёт событие и завершает 0x93bb8 со статусом r12d.

## 10. Ключевой пробел AKM 802.1X (ответ A)
Во всём .text imm 0xfac01 встречается 13 раз: 0x77160 (`mov [rcx],0xfac01` в 0x7708c — нормализация cipher 0x101 WEP), 0x77fe5 (`mov eax,0xfac01` в 0x77f58 WEP key setter), 0x38492 (mac80211 cipher_schemes init), остальные — `sub/cmp eax,0xfac01` в разборе cipher suite. В 0x75968/0x756ec записей 0xfac01 нет: в S+0x74 пишутся только 0xfac02 (0x75c00) и 0xfac08 (0x75bea). Значит AKM 00-0f-ac-01 (802.1X) в crypto-setup отсутствует — это и есть функциональный пробел WPA2-Enterprise (IE с AKM1 строится в 0x756ec, но akm_suites в connect-параметрах — нет). Патч T2 его закрывает.
