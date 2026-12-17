# PATCH-NOTES — `usbwifi_ndis650.sys` (x64, cab1): WPA2-Enterprise (802.1X), патч T1+T2

| | |
|---|---|
| Вход | `cabs\cab1\usbwifi_ndis650.sys`, 1 091 048 Б, sha256 `b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4` (сборка поставщика 22.52.6.815) |
| Выход | `dist\usbwifi_ndis650.sys`, 1 091 048 Б, sha256 `e539ccf59fa336ef4db86b334a14198b5656bf1a95b5d419b39ace78bedc3b6d` |
| Инструмент | `tools\apply_patch.py` (детерминированно, 2 запуска → одинаковый sha256; проверяет sha256 входа, исходные байты в обеих точках и 58×`0xCC` в кейве) |
| Адресация | ImageBase `0x140000000`; для `.text` **file offset = RVA − 0xC00**; отображение `llvm-objdump`: `0x1400xxxxx = 0x140000000 + RVA` |

## 1. Байты патча

| id | RVA | file offset | исходные байты | новые байты | смысл |
|---|---|---|---|---|---|
| T1 | `0x75b97` | `0x74f97` | 6 Б: `0f 85 3e 01 00 00` (`jne 0x75cdb`, reject-ветка) | 6 Б: `0f 85 e9 24 03 00` (`jne 0xa8086`, кейв) | цель: `0x75b9d + 0x000324e9 = 0xa8086` |
| T2 | `0xa8086` | `0xa7486` | 58 Б: `cc`×58 (int3-паддинг `0xa8086..0xa80c0`) | 42 Б: `83f8030f854cdcfcff8a442451f6d819c983e102894dbcc745e401ac0f00c745e001000000e902dbfcff` | кейв: `cmp eax,3; jne 0x75cdb; MFP; AKM 0xfac01; n_akm=1; jmp 0x75bb2` |

Остальные 16 байт паддинга (`0xa80b0..0xa80c0`) остаются `0xCC`. Длина файла и таблицы не меняются.

## 2. Дизассемблер (`llvm-objdump -d --x86-asm-syntax=intel --adjust-vma=0x140000000`)

Вето-строка до патча (`cabs\cab1\usbwifi_ndis650.sys`, RVA `0x75b80..0x75bf0`):
```
140075b8f: 8b 43 38        mov  eax, dword ptr [rbx + 0x38]   ; internal auth (см. 0x77044: RSNA=6 -> 3)
140075b92: a9 f3 ff ff ff  test eax, 0xfffffff3               ; пропускает только {0,4,8}
140075b97: 0f 85 3e 01 00 00  jne  0x140075cdb                 ; ===> reject-ветка
140075b9d: 83 f8 0c        cmp  eax, 0xc
140075ba0: 0f 84 35 01 00 00  je   0x140075cdb
```

После патча (`dist\usbwifi_ndis650.sys`, RVA `0x75b80..0x75bf0`):
```
140075b80: 41 bf 04 ac 0f 00           mov   r15d, 0xfac04
140075b86: 41 3b d7                    cmp   edx, r15d
140075b89: 0f 85 eb 00 00 00           jne   0x140075c7a
140075b8f: 8b 43 38                    mov   eax, dword ptr [rbx + 0x38]
140075b92: a9 f3 ff ff ff              test  eax, 0xfffffff3
140075b97: 0f 85 e9 24 03 00           jne   0x1400a8086        ; <-- T1: в кейв
140075b9d: 83 f8 0c                    cmp   eax, 0xc
140075ba0: 0f 84 35 01 00 00           je    0x140075cdb
140075ba6: 48 8d 0d 73 01 05 00        lea   rcx, [rip + 0x50173]   # 0x1400c5d20
140075bad: e8 bf 1e 03 00              call  0x1400a7a71
140075bb2: 8b 43 40                    mov   eax, dword ptr [rbx + 0x40]   ; <-- точка возврата из кейва
140075bb5: 89 45 c4                    mov   dword ptr [rbp - 0x3c], eax
140075bb8: 8b 43 38                    mov   eax, dword ptr [rbx + 0x38]
140075bbb: 44 89 7d cc                 mov   dword ptr [rbp - 0x34], r15d
140075bbf: 44 8d 7f 01                 lea   r15d, [rdi + 0x1]
140075bc3: 44 89 7d c8                 mov   dword ptr [rbp - 0x38], r15d
140075bc7: 40 88 7d 29                 mov   byte ptr [rbp + 0x29], dil
140075bcb: a9 f7 ff ff ff              test  eax, 0xfffffff7
140075bd0: 74 25                       je    0x140075bf7
140075bd2: 83 f8 04                    cmp   eax, 0x4
140075bd5: 75 49                       jne   0x140075c20
140075bd7: 48 8d 0d 62 01 05 00        lea   rcx, [rip + 0x50162]   # 0x1400c5d40
140075bde: e8 8e 1e 03 00              call  0x1400a7a71
140075be3: c7 45 a0 04 00 00 00        mov   dword ptr [rbp - 0x60], 0x4
140075bea: c7 45 e4 08 ac 0f 00        mov   dword ptr [rbp - 0x1c], 0xfac08
```

Кейв (`dist\usbwifi_ndis650.sys`, RVA `0xa8086..0xa80c0`, вывод `llvm-objdump` целиком):
```
1400a8086: 83 f8 03                    cmp   eax, 0x3
1400a8089: 0f 85 4c dc fc ff           jne   0x140075cdb            ; не EAP -> reject, как раньше
1400a808f: 8a 44 24 51                 mov   al, byte ptr [rsp + 0x51]  ; MFP-признак (как в PSK-ветке 0x75c12)
1400a8093: f6 d8                       neg   al
1400a8095: 19 c9                       sbb   ecx, ecx
1400a8097: 83 e1 02                    and   ecx, 0x2               ; 0 или 2
1400a809a: 89 4d bc                    mov   dword ptr [rbp - 0x44], ecx   ; S+0x4c = MFP
1400a809d: c7 45 e4 01 ac 0f 00        mov   dword ptr [rbp - 0x1c], 0xfac01  ; AKM 00-0F-AC:1 (802.1X)
1400a80a4: c7 45 e0 01 00 00 00        mov   dword ptr [rbp - 0x20], 0x1     ; n_akm = 1
1400a80ab: e9 02 db fc ff              jmp   0x140075bb2              ; продолжение CCMP-ветки
1400a80b0: cc                          int3
... (0xcc до 0xa80bf)
```

Косвенная проверка целей переходов: `0x75b9d + 0x000324e9 = 0xa8086`; `0xa808f + (-0x323b4) = 0x75cdb`
(`0f 85 4c dc fc ff` → rel32 `0xfffcdc4c`); `0xa80b0 + (-0x324fe) = 0x75bb2` (`e9 02 db fc ff` → `0xfffcdb02`).

## 3. Ожидаемое поведение

- `connect` с `WDI_AUTH_ALGORITHM = RSNA (6)` и unicast cipher CCMP (`0xfac04`): внутренний auth = `3` (`NETWORK_EAP`)
  теперь не отбрасывается; в запрос пишутся `auth_type = 3` (установлен в `0x75b38..0x75b44` до фильтра),
  `pairwise = 0xfac04`, `akm = 0xfac01` (802.1X), `n_akm = 1`, MFP-поле `0`/`2`, privacy и RSN IE — как в исходной CCMP-ветке.
  Далее `0x843e8` (cfg80211_connect) с непустой крипто-частью → должен начаться 802.1X (EAPOL ведёт ОС).
- `auth ∈ {0,4,8}` (Open, WPA2-PSK, WPA3-Personal SAE): путь не изменён (фильтр `test eax,0xfffffff3` их не ловит).
- `auth ∉ {0,3,4,8}` (1,2,5,6,7,9,…): `jne` в кейв → `cmp eax,3` → `jne 0x75cdb` — reject-ветка, как раньше.
- `auth == 3`, но unicast cipher ≠ CCMP (например TKIP): ветка `0x75c7a` не патчилась → поведение прежнее (деградация в PSK).
- Capability-массивы (`0xfc090/0xfc140/0xfc1f0`) и `0x8d6a8` не тронуты → `netsh wlan show drivers` не изменится.
- Ожидаемый след в логах: для Enterprise-connect исчезает сообщение `===> Unknown UnicastAlgorithm = %d` (строка RVA `0xc5da0`).

## 4. Что НЕ проверено

- **Живое подключение** пропатченного драйвера к WPA2-Enterprise (IKBFU-WiFi) и регресс WPA2-PSK/Open/WPA3-Personal —
  только установка + динамика (Wave D). Не проверялось и то, что нижний слой (mac80211-порт `0x848e4`, прошивка) не
  отвергает `auth_type=3` по другим причинам.
- Корректность значения MFP-поля `[rbp-0x44]` (0 или 2) при отсутствии MFP в BSS — взято по аналогии с PSK-веткой.
- Поведение при `[rbx+0x154] == 0` (нет RSN IE из BSS) для auth=3: ветка `0x75c37..0x75c44` IE не назначает
  (но такой OID, по анализу Wave A, и так получает `0xc0000001` в `0x9199f/0x919b7`).
- TKIP-Enterprise (ветка `0x75c7a`) — не покрыт.
- WPA3-Enterprise (auth 11) и 192-bit (auth 8) — отсутствуют в capability-списках и в коде; это отдельный патч (новые пары, AKM 00-0F-AC:5/12, GCMP/GCMP_256/CCMP_256 в `0x77168`).
- Установка на реальной машине (`pnputil /add-driver ... /install`, загрузка тест-подписанного драйвера, поведение при
  `PnpLockdown = 1`) — не выполнялась воркером (нет прав администратора, запрет на системные изменения); подпись и
  проверка подписи проверены только на копиях в `out\wave-c\sign_test\`.
