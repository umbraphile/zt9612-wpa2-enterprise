# VERIFY.md — WAVE C: пакет пропатченного драйвера ZT9612 (собственные прогоны воркера)

Дата: 2026-12-17 (RTZ, UTC+2). Хост: `DESKTOP-2KT8AHN`, Windows 11 x64, git-bash (MSYS) + PowerShell 7.5.0 + Windows PowerShell 5.1.26100.2161.
Python: `C:\Users\osakadrift\wifi6-re\.venv\Scripts\python.exe` (3.12.13, pefile 2024.8.26).
Все команды ниже выполнены воркером **без прав администратора**. Воркер НЕ выполнял `bcdedit`, `pnputil /add-driver`,
`pnputil /delete-driver`, импорт сертификатов в LocalMachine, не менял файлы в `System32` и не трогал `cabs\`,
`out\wave-a\`, `out\wave-b\`. Всё, что менялось: `dist\`, `tools\`, `out\wave-c\` (и временный тестовый сертификат
`CurrentUser\My`, созданный для подписи копии и удалённый после проверки — см. §8).

Содержание: §1 контрольные суммы · §2 apply_patch.py self-test · §3 apply_patch.py (cab1→dist) · §4 build_dist.py +
makecat + состав каталога · §5 INF diff · §6 дизассемблер · §7 sign_install.ps1 (синтаксис, -WhatIf, юнит-проверки) ·
§8 подпись/проверка на копиях · §9 итоговое состояние хоста · §10 что может проверить только владелец ·
§11 замечания/отклонения.

---

## 1. Контрольные суммы

Вход (read-only, сверено с `SHA256_IN.txt`):

```
$ sha256sum cabs/cab1/usbwifi_ndis650.sys cabs/cab1/usbwifi_ndis650.inf cabs/cab1/usbwifi_ndis650.cat
b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4 *cabs/cab1/usbwifi_ndis650.sys
44b7d676b61d47c63a6b255ff634f61224d62d779e5c3b00e104b89ce56a46ea *cabs/cab1/usbwifi_ndis650.inf
0c0ccd2d7604a2443e508ae800f364828ad9f31349456ef704a512a0245e5aa4 *cabs/cab1/usbwifi_ndis650.cat
```
(совпадают с `SHA256_IN.txt` для `cab1/*`; `cabs\` не изменялся)

`dist\` (до подписи владельцем; `sha256sum dist/*`):

```
0cbfebc6c84fd271b821e001524c44e0cf062c7fccb6be88ad707b12eac596ad *dist/PATCH-NOTES.md
25494d5184527e3552f5d958b3f56d1c4954ec15b72bd5dd7ecd54255a160f9c *dist/README-RU.md
f7a76fce4eb1aee41c6e6eac5c6bbe306645c623f89ccb1b32f81d91f0216487 *dist/uninstall_patched.ps1
eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9 *dist/usbwifi_ndis650.inf
e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d *dist/usbwifi_ndis650.sys
fe90ff4971e225c24c289f721ae0353c01aa2ebc744d79e10eb965ee3548af0f *dist/usbwifi_ndis650_patched.cat
```

`dist\usbwifi_ndis650.sys` sha256 = `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d` — **совпадает**
с эталоном контракта (и независимой проверкой оркестратора, `tools\orch_accept_a.py`). Размер 1 091 048 Б (как у входа).
Проверка через python `hashlib` (независимо от `sha256sum`), реальный вывод:

```
$ .venv/Scripts/python.exe -c "
import hashlib, os
for f in ['dist/usbwifi_ndis650.sys','dist/usbwifi_ndis650.inf','dist/usbwifi_ndis650_patched.cat','dist/README-RU.md','dist/PATCH-NOTES.md','dist/uninstall_patched.ps1']:
    print(hashlib.sha256(open(f,'rb').read()).hexdigest(), os.path.getsize(f), f)
"
e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d 1091048 dist/usbwifi_ndis650.sys
eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9 6717 dist/usbwifi_ndis650.inf
fe90ff4971e225c24c289f721ae0353c01aa2ebc744d79e10eb965ee3548af0f 716 dist/usbwifi_ndis650_patched.cat
25494d5184527e3552f5d958b3f56d1c4954ec15b72bd5dd7ecd54255a160f9c 16068 dist/README-RU.md
0cbfebc6c84fd271b821e001524c44e0cf062c7fccb6be88ad707b12eac596ad 8431 dist/PATCH-NOTES.md
f7a76fce4eb1aee41c6e6eac5c6bbe306645c623f89ccb1b32f81d91f0216487 1968 dist/uninstall_patched.ps1
```
(внутри `apply_patch.py` есть и собственный контроль: `OK: output sha256 matches expected patched hash e539ccf5...b3b6d`,
см. §3; независимо в §4 `Authenticode PE sha256` каталога сверен с PE-хэшем файла).

---

## 2. `tools\apply_patch.py --self-test` (реальный вывод, `out\wave-c\apply_patch_selftest.log`)

```
$ .venv/Scripts/python.exe tools/apply_patch.py --self-test      # exit 0
apply_patch.py --self-test
expected input  sha256: b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4
expected output sha256: e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
clean input: C:\Users\osakadrift\wifi6-re\cabs\cab1\usbwifi_ndis650.sys
------------------------------------------------------------------------
[PASS] case a: clean input -> patched, sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d, 2 runs identical
       run1 out: out: C:/Users/OSAKAD~1/AppData/Local/Temp/apply_patch_selftest_nq1lv9nh/a1.sys
       run1 sha: sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
       run2 sha: sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
[PASS] case b: wrong-hash input (byte 0x8000 flipped) -> refused, exit 2, no output written
       message: REFUSED: input sha256 mismatch: got 985896fc60700c318926dbadf6d7c2140d5ffd5d3d300297336488b0551f4030, expected vendor build b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4; refusing to patch
[PASS] case c: already-patched input -> refused, exit 2, no output written
       message: REFUSED: input is ALREADY PATCHED (sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d); refusing
------------------------------------------------------------------------
SELF-TEST: ALL PASS (3/3)
```
Код возврата — 0 (проверено `echo $?` → `SELFTEST_EXIT=0`). Кейс (a) включает детерминированность: два запуска дают
один и тот же sha256; кейсы (b)/(c) — отказ с кодом 2 без записи выходного файла.

---

## 3. `tools\apply_patch.py` (по умолчанию: `cabs\cab1` → `dist`), реальный вывод

```
$ .venv/Scripts/python.exe tools/apply_patch.py        # exit 0
in : C:\Users\osakadrift\wifi6-re\cabs\cab1\usbwifi_ndis650.sys
     sha256 b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4 (vendor build, verified)
T1 : file 0x74f97 (RVA 0x75b97)  0f853e010000 -> 0f85e9240300
T2 : file 0xa7486 (RVA 0xa8086)  58 bytes of 0xcc -> 83f8030f854cdcfcff8a442451f6d819c983e102894dbcc745e401ac0f00c745e001000000e902dbfcff
out: C:\Users\osakadrift\wifi6-re\dist\usbwifi_ndis650.sys
     sha256 e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
OK: output sha256 matches expected patched hash e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
```
Независимый повторный прогон эталонного скрипта оркестратора (`tools\orch_accept_a.py`, read-only) и `sha256sum`:

```
$ .venv/Scripts/python.exe tools/orch_accept_a.py | tail -3
  multicast_mgmt 0xfa7f0 [(7, 6), (6, 6), (9, 6)]
my patched sha256: e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
T1 jne target rva: 0xa8086
$ sha256sum dist/usbwifi_ndis650.sys
e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d *dist/usbwifi_ndis650.sys
```

---

## 4. `tools\build_dist.py` + `makecat` + состав каталога (реальный вывод, `out\wave-c\build_dist.log`)

```
$ .venv/Scripts/python.exe tools/build_dist.py        # exit 0
== build_dist.py ==
root: C:\Users\osakadrift\wifi6-re

[1/4] usbwifi_ndis650.sys
dist sys already patched: e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
dist sys sha256: e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d (OK)

[2/4] usbwifi_ndis650.inf
edited: CatalogFile	= usbwifi_ndis650.cat -> CatalogFile	= usbwifi_ndis650_patched.cat
edited: DriverVer = 06/11/2026,22.52.6.815 -> DriverVer = 12/17/2026,22.52.6.816
dist inf written: 6717 bytes, sha256 eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9

[3/4] cdf
cdf written: C:\Users\osakadrift\wifi6-re\tools\usbwifi_ndis650_patched.cdf

[4/4] makecat
makecat: C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\makecat.exe
opened:    tools\usbwifi_ndis650_patched.cdf
    attribute: OSAttr
processing: <HASH>usbwifi_ndis650.inf
    attribute: File
processing: <HASH>usbwifi_ndis650.sys
    attribute: File
Succeeded
cat written: C:\Users\osakadrift\wifi6-re\dist\usbwifi_ndis650_patched.cat (716 bytes), sha256 fe90ff4971e225c24c289f721ae0353c01aa2ebc744d79e10eb965ee3548af0f

[verify] catalog membership
  member name usbwifi_ndis650.inf    in cat: YES
  member name usbwifi_ndis650.sys    in cat: YES
  sha256(inf) eca79bc7405c0ac0... in cat: YES
  Authenticode PE sha256(sys) 9db92f7bbd9d79d6... in cat: YES
  pe_authenticode_sha256(vendor cab1 sys) = 0d4fd355670f7be87a8227b5162bca012b43e8078acb1322043f3ef23ebf8c
  vendor PE hash == member hash in vendor cab1 catalog (0d4fd355670f7be8...): YES
  pe_authenticode_sha256(dist sys) = 9db92f7bbd9d79d6dd4e3066731a3ae06bcede4468619e7ee24b1fdcca15c2dc (expected 9db92f7bbd9d79d6dd4e3066731a3ae06bcede4468619e7ee24b1fdcca15c2dc)

BUILD OK
```
(строка `vendor PE hash == ...` в реальном логе содержит полный хэш: `0d4fd355670f7be87a8227b5162bca012b43e8078acb1322043f7b3ef23ebf8c`; сверка алгоритма Authenticode PE digest:
«skip» полей CheckSum(4 Б) и Security directory entry(8 Б) + отбрасывание certificate table; на vendor-файле даёт ровно
член #1 родного каталога `cabs\cab1\usbwifi_ndis650.cat`, т.е. реализация подтверждена на эталоне.)

Структура нового каталога (`dist\usbwifi_ndis650_patched.cat`, 716 Б) — проверка OID/имён:

```
dist cat size 716 sha256 fe90ff4971e225c24c289f721ae0353c01aa2ebc744d79e10eb965ee3548af0f
  OID sha1 (1.3.14.3.2.26)                     count=0
  OID sha256 (2.16.840.1.101.3.4.2.1)          count=2
  OID CTL v3 1.3.6.1.4.1.311.12.1.3            count=1
  OID CTL v2 1.3.6.1.4.1.311.12.1.2            count=0
  OID File attr 1.3.6.1.4.1.311.12.2.1         count=3
  OID MemberV2 1.3.6.1.4.1.311.12.2.3          count=4
  OID SPC_INDIRECT_DATA 311.2.1.4              count=2
  OID SPC_PE_IMAGE_DATA 311.2.1.15             count=1
  OID SPC_CAB_DATA 311.2.1.25                  count=1
  name utf16le usbwifi_ndis650.inf   : True
  name utf16le usbwifi_ndis650.sys   : True
  sha256(inf) in cat: True eca79bc7405c0ac09f0e9e74556e180dad39c95ccd62d78b1da6521c190915c9
  pe_hash(dist sys) in cat: True
```
Т.е. каталог — формат v2 (CTL `1.3.6.1.4.1.311.12.1.3`), SHA-256, оба члена с атрибутом `File`; 1 PE-член (sys,
`SPC_PE_IMAGE_DATA`), 1 CAB-член (inf, `SPC_CAB_DATA`). Замечание: makecat по умолчанию (без `CatalogVersion=2` /
`HashAlgorithms=SHA256`) делает старый SHA-1 каталог v1.2 — в CDF явно заданы v2+SHA256 и `<HASH>`+`ATTR1 File=`.

---

## 5. INF diff (`out\wave-c\inf_diff.txt`, `diff -u` без CR)

```diff
-CatalogFile	= usbwifi_ndis650.cat
-DriverVer = 06/11/2026,22.52.6.815
+CatalogFile	= usbwifi_ndis650_patched.cat
+DriverVer = 12/17/2026,22.52.6.816
```
Ровно 2 строки; `Provider`, 8 строк HWID (`USB\VID_350B&PID_*`), `[ZTOP.CopyFiles]`, `KmdfLibraryVersion = 1.15`,
`PnpLockdown = 1` — без изменений (проверяется в `build_dist.py`: счётчик HWID = 8, наличие PnpLockdown/KMDF).
`file dist/usbwifi_ndis650.inf` → `Windows setup INFormation`; без BOM; CRLF сохранены (побайтовая замена).

---

## 6. Дизассемблер (`llvm-objdump -d --x86-asm-syntax=intel --adjust-vma=0x140000000`, файлы в `out\wave-c\disasm_*.txt`)

Пропатченный регион 0x75b80–0x75bf0 (`dist\usbwifi_ndis650.sys`, `disasm_patched_T1.txt`):
```
140075b80: 41 bf 04 ac 0f 00           mov   r15d, 0xfac04
140075b86: 41 3b d7                    cmp   edx, r15d
140075b89: 0f 85 eb 00 00 00           jne   0x140075c7a <.text+0x74c7a>
140075b8f: 8b 43 38                    mov   eax, dword ptr [rbx + 0x38]
140075b92: a9 f3 ff ff ff              test  eax, 0xfffffff3
140075b97: 0f 85 e9 24 03 00           jne   0x1400a8086 <.text+0xa7086>
140075b9d: 83 f8 0c                    cmp   eax, 0xc
140075ba0: 0f 84 35 01 00 00           je    0x140075cdb <.text+0x74cdb>
140075ba6: 48 8d 0d 73 01 05 00        lea   rcx, [rip + 0x50173]    # 0x1400c5d20 <.text+0xc4d20>
140075bad: e8 bf 1e 03 00              call  0x1400a7a71 <.text+0xa6a71>
140075bb2: 8b 43 40                    mov   eax, dword ptr [rbx + 0x40]
140075bb5: 89 45 c4                    mov   dword ptr [rbp - 0x3c], eax
140075bb8: 8b 43 38                    mov   eax, dword ptr [rbx + 0x38]
140075bbb: 44 89 7d cc                 mov   dword ptr [rbp - 0x34], r15d
140075bbf: 44 8d 7f 01                 lea   r15d, [rdi + 0x1]
140075bc3: 44 89 7d c8                 mov   dword ptr [rbp - 0x38], r15d
140075bc7: 40 88 7d 29                 mov   byte ptr [rbp + 0x29], dil
140075bcb: a9 f7 ff ff ff              test  eax, 0xfffffff7
140075bd0: 74 25                       je    0x140075bf7 <.text+0x74bf7>
140075bd2: 83 f8 04                    cmp   eax, 0x4
140075bd5: 75 49                       jne   0x140075c20 <.text+0x74c20>
140075bd7: 48 8d 0d 62 01 05 00        lea   rcx, [rip + 0x50162]    # 0x1400c5d40 <.text+0xc4d40>
140075bde: e8 8e 1e 03 00              call  0x1400a7a71 <.text+0xa6a71>
140075be3: c7 45 a0 04 00 00 00        mov   dword ptr [rbp - 0x60], 0x4
140075bea: c7 45 e4 08 ac 0f 00        mov   dword ptr [rbp - 0x1c], 0xfac08
```
Вендорская версия того же места (`cabs\cab1\usbwifi_ndis650.sys`, `disasm_vendor_T1.txt`) — отличие только в строке T1:
```
140075b97: 0f 85 3e 01 00 00           jne   0x140075cdb <.text+0x74cdb>
```

Кейв (`dist\usbwifi_ndis650.sys`, RVA 0xa8086..0xa80c0, `disasm_patched_cave.txt`, вывод целиком):
```
1400a8086: 83 f8 03                    cmp   eax, 0x3
1400a8089: 0f 85 4c dc fc ff           jne   0x140075cdb <.text+0x74cdb>
1400a808f: 8a 44 24 51                 mov   al, byte ptr [rsp + 0x51]
1400a8093: f6 d8                       neg   al
1400a8095: 19 c9                       sbb   ecx, ecx
1400a8097: 83 e1 02                    and   ecx, 0x2
1400a809a: 89 4d bc                    mov   dword ptr [rbp - 0x44], ecx
1400a809d: c7 45 e4 01 ac 0f 00        mov   dword ptr [rbp - 0x1c], 0xfac01
1400a80a4: c7 45 e0 01 00 00 00        mov   dword ptr [rbp - 0x20], 0x1
1400a80ab: e9 02 db fc ff              jmp   0x140075bb2 <.text+0x74bb2>
1400a80b0: cc                          int3
... (0xa80b0..0xa80bf: 16 байт 0xcc, паддинг)
```
(вывод `llvm-objdump` для 0xa80b0..0xa80bf — 16 строк `int3`; сокращено только их перечисление, полный текст в файле).
Цели переходов сходятся: `0x75b9d + 0x000324e9 = 0xa8086`; `0xa808f − 0x323b4 = 0x75cdb`; `0xa80b0 − 0x324fe = 0x75bb2`.

---

## 7. `tools\sign_install.ps1` (синтаксис, `-WhatIf`, юнит-проверки)

Полный лог: `out\wave-c\sign_install_dryrun.log` (112 строк) и `out\wave-c\sign_install_whatif.log`.
Ключевые факты оттуда (реальный вывод):

```
### 1. Проверка синтаксиса PowerShell 7 (7.5.0) — [Parser]::ParseFile
7.5.0  ParseFile(C:/Users/osakadrift/wifi6-re/tools/sign_install.ps1): errors=0, tokens=5205
TOTAL PARSE ERRORS: 0
7.5.0  ParseFile(C:/Users/osakadrift/wifi6-re/dist/uninstall_patched.ps1): errors=0, tokens=153
TOTAL PARSE ERRORS: 0

### 2. Проверка синтаксиса Windows PowerShell 5.1 — [Parser]::ParseFile
5.1.26100.2161  ParseFile(C:\Users\osakadrift\wifi6-re\tools\sign_install.ps1): errors=0, tokens=5205
TOTAL PARSE ERRORS: 0
5.1.26100.2161  ParseFile(C:\Users\osakadrift\wifi6-re\dist\uninstall_patched.ps1): errors=0, tokens=153
TOTAL PARSE ERRORS: 0
```

`-WhatIf` БЕЗ администратора (PowerShell 7) — выход 0, план напечатан, ничего не изменено:
```
[2026-12-17 18:37:31] INFO  Проверка: администратор=НЕТ; Secure Boot=UEFISecureBootEnabled=0; testsigning активен=False (источник CodeIntegrity); sys есть=True; inf есть=True; cat есть=True
[2026-12-17 18:37:31] INFO  Проверка: dist\sys sha256=e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d
[2026-12-17 18:37:31] INFO  Проверка: dist\sys подписан нашим сертификатом=False; INF DriverVer=12/17/2026,22.52.6.816->True; INF CatalogFile=usbwifi_ndis650_patched.cat->True
[2026-12-17 18:37:31] INFO  ==================== ПЛАН УСТАНОВКИ (-WhatIf). Ничего не выполняется. ====================
[2026-12-17 18:37:31] INFO  Права администратора     : нет (реальный запуск требует администратора)
[2026-12-17 18:37:31] INFO  Secure Boot (реестр)     : UEFISecureBootEnabled=0
[2026-12-17 18:37:31] INFO  testsigning сейчас       : активно=False; источник=CodeIntegrity; CodeIntegrityOptions=0x2001
...
[2026-12-17 18:37:31] INFO   10. итог, код выхода 0
[2026-12-17 18:37:31] INFO  РЕЖИМ -WhatIf: никаких изменений не внесено. Код выхода: 0
exit=0
```
(`-WhatIf` работает и в Windows PowerShell 5.1: `PS51_WHATIF_EXIT=0`, журнал тот же.) `-Rollback -WhatIf` и
`dist\uninstall_patched.ps1 -WhatIf` — тоже exit 0 и печатают план отката (шаги 1–5), см. dryrun-лог.
Реальный запуск **без** администратора и без `-WhatIf` — отказ ДО любых изменений:
```
ERROR ОШИБКА: требуются права администратора. Запустите PowerShell «от имени администратора» и повторите.
INFO  Код выхода: 2
exit=2
```
После этих запусков: `prior_state.json` не создан, `dist\*` не изменены (sha256 в §1).

Юнит-проверки функций скрипта на реальных данных (`out\wave-c\unit_ps.log`, через служебный хук
`ZT9612_FUNCTIONS_ONLY=1` — функция `Get-OurDriverStorePackages` гоняется на настоящем выводе `pnputil /enum-drivers`):
```
--- Get-SecureBootInfo ---
Present=True Name=UEFISecureBootEnabled Value=0
--- Get-TestSigningActive ---
Active=False Source=CodeIntegrity Options=8193
--- Find-Signtool ---
signtool=C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe
--- Get-OurCurrentUserCert ---
certPresent=False 
--- Get-TestsigningStored (non-elevated bcdedit) ---
Ok=False Value= RawLen=112
--- Get-OurDriverStorePackages on REAL pnputil /enum-drivers output ---
real enum lines: 1218
matched OUR packages in real store (expect 0): 0
vendor block oem150 present in output: True
vendor block contains 22.52.6.815: True
--- synthetic block for OUR package (oem999.inf, usbwifi_ndis650.inf, 22.52.6.816) ---
synthetic matched (expect 1): 1 -> oem999.inf
guard ^oem\d+\.inf$ passes: True
```
То есть: пакет поставщика (`oem150.inf`, 22.52.6.815) под критерий «наш» (исходное имя `usbwifi_ndis650.inf` **и** версия
22.52.6.816) не попадает; синтетический блок нашего пакета выбирается; защита `^oem\d+\.inf$` перед `/delete-driver` работает.
`Get-TestsigningStored` без админа возвращает `Ok=False` (bcdedit требует прав) — в привилегированном запуске будет `Ok=True`.

Создание сертификата и экспорт (те же параметры, что в скрипте: `New-SelfSignedCertificate -Type CodeSigningCert
-Subject 'CN=ZT9612 Test Patch' -FriendlyName 'ZT9612-Test-Patch' -KeyUsage DigitalSignature -CertStoreLocation
Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(2)`, затем `Export-PfxCertificate` со случайным паролем и
`.NET Export(Cert)`; только `CurrentUser\My`, без импорта доверия) — проверено в PowerShell 7 и 5.1
(`out\wave-c\sign_test\cert_export_probe.log`, скрипт `cert_export_probe.ps1`):

```
--- PowerShell 7 ---
PS 7.5.0 probe start
created: BBAD5F9B75E9A1A063B09D54868345E4B65BDC4C notAfter=12/17/2028 18:44:51
Export-PfxCertificate ok, size=2670
.NET Export(Pfx, pwd) ok, size=2622
.NET Export(Cert) ok, size=780
cert removed: True
finally ran (exit inside try)
exit=3
--- Windows PowerShell 5.1 ---
PS 5.1.26100.2161 probe start
created: 3D997BF70AC961C467E39B52B65E0A8EC77BE2A8 notAfter=12/17/2028 18:44:52
Export-PfxCertificate ok, size=2670
.NET Export(Pfx, pwd) ok, size=2622
.NET Export(Cert) ok, size=780
cert removed: True
finally ran (exit inside try)
exit=3
```
(`exit=3` — намеренная проверка, что `finally` выполняется при `exit` внутри `try`, т.е. временный PFX удаляется и на
путях ошибки; после проб сертификатов ZT9612 в `CurrentUser\My` — 0.)

Что проверено статически/чтением кода (не исполнялось, т.к. требует админа): порядок шагов этап 1/2 → код 10 →
повторный запуск → `pnputil /add-driver ... /install` → отчёты → код 0; вызовы `bcdedit /set testsigning on|off`,
`pnputil /add-driver`, `pnputil /delete-driver` (только для нашего имени+версии), импорт сертификата в
`LocalMachine\Root`/`TrustedPublisher`, удаление по отпечатку, `netsh wlan show drivers` через `Start-Process -RedirectStandardOutput`.

---

## 8. Подпись и проверка подписи на КОПИЯХ (`out\wave-c\sign_test\`), без установки доверия

Выполнено в `out\wave-c\sign_test\`: скопированы `dist`-файлы (`usbwifi_ndis650.sys` с sha256 `e539ccf5…`), заново
собран каталог `sign_test.cat` через makecat, создан тестовый сертификат **только в `CurrentUser\My`**
(`CN=ZT9612 Test Patch`, FriendlyName `ZT9612-Test-Patch`, KeyUsage DigitalSignature, EKU Code Signing
`1.3.6.1.5.5.7.3.3`), подписаны копии, проверены; в LocalMachine ничего не импортировалось. Реальный вывод
(`sign_test\sign_test.log`, выдержка; пустые строки signtool опущены):

```
== makecat on the copies ==
makecat: opened:    sign_test.cdf
makecat:     attribute: OSAttr
makecat: processing: <HASH>usbwifi_ndis650.inf
makecat:     attribute: File
makecat: processing: <HASH>usbwifi_ndis650.sys
makecat:     attribute: File
makecat: Succeeded
makecat exit: 0
copy cat sha256: eeb5e1796c72c67ba9d0c94690e41fd3a68ef129c4dfb111c350f719a6a2540b
== CurrentUser test cert ==
created new cert
cert subject : CN=ZT9612 Test Patch
cert thumb   : 562163A74891BBAEC5E8DF60DE7CAC452433AFEE
cert EKU     : Подписывание кода (1.3.6.1.5.5.7.3.3)
cert FriendlyName: ZT9612-Test-Patch
pfx created (random password, not printed): C:\Users\osakadrift\AppData\Local\Temp\zt9612_signtest_7c25e852f07e487f9e48673a431128f8.pfx
== signtool sign sys copy ==
signtool: Done Adding Additional Store
signtool: Successfully signed: C:\Users\osakadrift\wifi6-re\out\wave-c\sign_test\usbwifi_ndis650.sys
signtool sign sys exit: 0
== signtool sign cat copy ==
signtool: Successfully signed: C:\Users\osakadrift\wifi6-re\out\wave-c\sign_test\sign_test.cat
signtool sign cat exit: 0
== signtool verify /pa /v sys copy (no trust anchor installed -> expected chain error) ==
verify-sys: Verifying: C:\Users\osakadrift\wifi6-re\out\wave-c\sign_test\usbwifi_ndis650.sys
verify-sys: Signature Index: 0 (Primary Signature)
verify-sys: Hash of file (sha256): 9DB92F7BBD9D79D6DD4E3066731A3AE06BCEDE4468619E7EE24B1FDCCA15C2DC
verify-sys: Signing Certificate Chain:
verify-sys:     Issued to: ZT9612 Test Patch
verify-sys:     Issued by: ZT9612 Test Patch
verify-sys:     Expires:   Fri Dec 17 18:33:19 2027
verify-sys:     SHA1 hash: 562163A74891BBAEC5E8DF60DE7CAC452433AFEE
verify-sys: File is not timestamped.
verify-sys: Number of errors: 1
verify-sys: SignTool Error: A certificate chain processed, but terminated in a root
verify-sys: 	certificate which is not trusted by the trust provider.
signtool verify sys exit: 1
== signtool verify /pa /v cat copy ==
verify-cat: Verifying: C:\Users\osakadrift\wifi6-re\out\wave-c\sign_test\sign_test.cat
verify-cat: Hash of file (sha256): 6F783681B1626EA525932F01D852EB744872CD2D5F908409B8653DD06EAB5918
verify-cat:     Issued to: ZT9612 Test Patch
verify-cat:     Issued by: ZT9612 Test Patch
verify-cat:     SHA1 hash: 562163A74891BBAEC5E8DF60DE7CAC452433AFEE
verify-cat: File is not timestamped.
verify-cat: SignTool Error: A certificate chain processed, but terminated in a root
verify-cat: 	certificate which is not trusted by the trust provider.
signtool verify cat exit: 1
pfx deleted: True
```
`verify /pa` ожидаемо не проходит **только** по цепочке (корень не установлен в доверенные — воркеру запрещено):
ошибка `CERT_E_UNTRUSTEDROOT` (0x800B0109), при этом signtool сам показывает корректный `Hash of file (sha256)` .sys,
совпадающий с Authenticode PE-хэшем (`9DB92F7B…C2DC`), и наш сертификат-подписант. В привилегированном запуске
`sign_install.ps1` добавляет `.cer` в `LocalMachine\Root` и `LocalMachine\TrustedPublisher`, после чего `verify /pa` должен пройти.

Криптографическая проверка подписей без цепочки (`sign_test\crypto_check.log`, .NET `SignedCms.CheckSignature(verifySignatureOnly=true)`):
```
sign_test.cat: CheckSignature(verifySignatureOnly=true) -> OK (signature valid, chain not checked); signer=CN=ZT9612 Test Patch; thumbprint=562163A74891BBAEC5E8DF60DE7CAC452433AFEE
sys_pkcs7.der: CheckSignature(verifySignatureOnly=true) -> OK (signature valid, chain not checked); signer=CN=ZT9612 Test Patch; thumbprint=562163A74891BBAEC5E8DF60DE7CAC452433AFEE
```
Проверка содержимого (python, `.venv`):
```
signed sys size 1074632 cert_off 0x106000 cert_size 1480
WIN_CERTIFICATE: dwLength 1480 wRevision 0x200 wCertificateType 0x2
auth(signed sys)  = 9db92f7bbd9d79d6dd4e3066731a3ae06bcede4468619e7ee24b1fdcca15c2dc
auth(dist   sys)  = 9db92f7bbd9d79d6dd4e3066731a3ae06bcede4468619e7ee24b1fdcca15c2dc
digest(signed) in pkcs7: True  digest(dist) in pkcs7: True
same authentihash signed vs unsigned: True
signed cat contains auth(sys) digest: True  contains sha256(inf): True
```
Вывод: встроенная подпись .sys и подпись каталога криптографически валидны; Authenticode-хэш .sys не меняется при
подписи (CheckSum и certificate table исключены), поэтому каталог, собранный из неподписанного `dist\sys`, остаётся
валидным и после подписи .sys — т.е. порядок «makecat → подписать cat и sys» корректен. `dist\*` в этом тесте не
подписывались (sha256 dist не изменились, §1).

---

## 9. Итоговое состояние хоста (после всех прогонов)

```
$ sha256sum dist/*            # см. §1 — без изменений
$ /c/Program Files/PowerShell/7/pwsh.exe -NoProfile -Command "..."
removed test cert from CurrentUser\My: 562163A74891BBAEC5E8DF60DE7CAC452433AFEE
remaining ZT9612 certs in CurrentUser\My: 0
ZT9612 certs in LocalMachine\Root: 0
ZT9612 certs in LocalMachine\TrustedPublisher: 0
prior_state.json существует? Нет        # создаёт только привилегированный запуск
```
(`sign_test\cleanup.log`). Признак тестового режима подписи в текущей загрузке: `CodeIntegrityOptions=0x2001`
(бит `CODEINTEGRITY_OPTION_TESTSIGN=0x2` не установлен); `pnputil /enum-drivers`: наш пакет отсутствует,
`oem150.inf` (поставщик, 22.52.6.815) на месте; `Get-PnpDevice`: `USB\VID_350B&PID_9612\B40418000012`, Status=OK,
Problem=CM_PROB_NONE, FriendlyName `USB 802.11AX Wireless Adapter`.

Воркер создал и затем удалил 1 тестовый сертификат в `CurrentUser\My`; никаких других изменений системы не было.

---

## 10. Что может проверить только привилегированный запуск владельца

1. Создание сертификата `New-SelfSignedCertificate` (если ещё нет) и экспорт `.cer` в `dist\ZT9612-Test-Patch.cer`,
   импорт в `Cert:\LocalMachine\Root` и `Cert:\LocalMachine\TrustedPublisher` — требует прав администратора.
2. `signtool sign` на **`dist`**-файлах и `signtool verify /pa /v` → ожидается успех (в тесте на копиях — только ошибка
   цепочки из-за отсутствия доверенного корня).
3. Чтение/запись `bcdedit` (сохранение `prior_state.json`, `bcdedit /set testsigning on`), код выхода 10 на этапе 1/2,
   активация тестового режима после перезагрузки и прохождение этапа 2/2.
4. `pnputil /add-driver dist\usbwifi_ndis650.inf /install` — установка пакета 22.52.6.816 на устройство
   `USB\VID_350B&PID_9612`; не заблокирует ли установку `PnpLockdown = 1` (см. §11 и README, раздел «Если pnputil не ставит пакет»).
5. Загрузка тест-подписанного драйвера, `netsh wlan show drivers` → версия 22.52.6.816, `Get-PnpDeviceProperty`
   `DEVPKEY_Device_DriverVersion`/`DriverInfPath` (новый `oemNNN.inf`).
6. Живое подключение к `IKBFU-WiFi` (WPA2-Enterprise, CCMP) и регресс WPA2-PSK/Open/WPA3-Personal (Wave D).
7. Откат: `pnputil /delete-driver oemNNN.inf /uninstall /force` только для нашего пакета и возврат `testsigning`
   (which пишет `prior_state.json`), удаление сертификата из LocalMachine-хранилищ.

---

## 11. Замечания и отклонения (честно)

- **Имя значения Secure Boot.** В контракте/FRAME указано `UEFISecureBoot=0`; фактически в реестре на этом хосте
  значение называется `UEFISecureBootEnabled` (`HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State`, DWORD `0x0`).
  Скрипт проверяет оба имени (`UEFISecureBootEnabled`, затем `UEFISecureBoot`), при отсутствии ключа считает Secure Boot выключенным.
- **`bcdedit` без прав администратора** возвращает код 1 (нет доступа) — в юнит-тесте `Get-TestsigningStored` дал `Ok=False`.
  В привилегированном запуске значение считывается до `bcdedit /set testsigning on`; если разобрать вывод не удалось
  (`testsigning_stored_bcdedit = null`), откат ставит `testsigning off` (соответствует текущему состоянию хоста, где
  testsigning не задан). `prior_state.json` никогда не перезаписывается повторными запусками.
- **Локализованный вывод `pnputil`.** На русской Windows `pnputil /enum-drivers` выводит подписи на русском (в консоли
  cp866). Разбор блоками по пустой строке + поиск ASCII-токенов (`oemNNN.inf`, `usbwifi_ndis650.inf`, `22.52.6.816`)
  не зависит от языка; проверено на реальном выводе (§7). Аналогично для `bcdedit` (идентификатор `testsigning`
  не локализуется; значение принимается как `Yes/No/1/0/on/off/да/нет`).
- **`signtool verify /pa` для `.sys`** в скрипте — предупреждение (WARN), а не фатальная ошибка: для установки драйвера
  Windows использует каталог, поэтому фатальной считается только ошибка проверки `.cat` (код 4).
- **Каталог.** makecat по умолчанию выдаёт SHA-1 каталог формата v1.2 (проверено: `CTL 311.12.1.2`, OID `1.3.14.3.2.26`,
  имена членов = хэши, без атрибута `File`). В `tools\usbwifi_ndis650_patched.cdf` включены `CatalogVersion=2`,
  `HashAlgorithms=SHA256`, `<HASH>`-префикс и `ATTR1=0x11010001:File:<имя>`; результат — v2/SHA-256 с именами (проверено §4).
- **`PnpLockdown = 1`** оставлен как у поставщика. Если он помешает установке тест-подписанного пакета, точная правка
  описана в `dist\README-RU.md` (убрать строку `PnpLockdown`, пересобрать cat, переподписать); воркер её не применял.
- **`verify /pa` в тесте на копиях** не проходит по причине отсутствия доверенного корня (воркеру запрещено импортировать
  сертификат в LocalMachine); валидность подписи подтверждена `SignedCms.CheckSignature(verifySignatureOnly=true)` и
  сверкой Authenticode-хэша; успешный `verify /pa` — пункт §10.1–10.2 для владельца.
- **Не проверялось:** привилегированный запуск `sign_install.ps1` (этапы 1/2 и 2/2), установка драйвера, живое
  подключение к Enterprise/WPA2-PSK; TKIP-Enterprise и WPA3-Enterprise в патч не входят (см. `PATCH-NOTES.md`).
- **Артефакты в `out\wave-c\`:** `VERIFY.md`, `sign_install_dryrun.log`, `sign_install_whatif.log`, `sign_install.log`
  (там же зафиксирован отказ запуска без админа, код 2), `unit_ps.log`, `apply_patch_selftest.log`, `apply_patch_run.log`,
  `build_dist.log`, `inf_diff.txt`, `disasm_patched_T1.txt`, `disasm_patched_cave.txt`, `disasm_vendor_T1.txt`,
  `sign_test\{run_sign_test.ps1, parse_check.ps1, unit_ps.ps1, cert_export_probe.ps1, sign_test.cdf, sign_test.cat, sign_test.log, crypto_check.log,
  cleanup.log, cert_export_probe.log, sys_pkcs7.der, usbwifi_ndis650.{sys,inf}, usbwifi_ndis650_patched.cat, ZT9612-Test-Patch.cer}`.
- **Новые файлы в `tools\`:** `apply_patch.py`, `build_dist.py`, `sign_install.ps1` (UTF-8 с BOM — для 5.1),
  `usbwifi_ndis650_patched.cdf`. Скрипты `.ps1` сохранены в UTF-8 с BOM, т.к. содержат кириллицу и должны одинаково
  читаться PowerShell 5.1 и 7.
