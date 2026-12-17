# Wave A / S2 — Microsoft Learn citations for WDI auth & cipher algorithms + capability TLVs

Collected 2026-12-17. Every numeric value below is verbatim from the fetched page; page text was
retrieved with `web_extract` on learn.microsoft.com (en-us). Nothing here is inferred.

---

## 1. WDI_AUTH_ALGORITHM — WiFiCx header `dot11wificxtypes.h` (has explicit numeric values)

URL: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dot11wificxtypes/ne-dot11wificxtypes-wdi_auth_algorithm

Header / requirements row: `Header | dot11wificxtypes.h`, `Minimum supported client | Windows 11`,
`Minimum supported server | Windows Server 2022`.

Syntax block (verbatim):

```cpp
typedef enum _WDI_AUTH_ALGORITHM {
  WDI_AUTH_ALGO_UNKNOWN = 0,
  WDI_AUTH_ALGO_80211_OPEN = 1,
  WDI_AUTH_ALGO_80211_SHARED_KEY = 2,
  WDI_AUTH_ALGO_WPA = 3,
  WDI_AUTH_ALGO_WPA_PSK = 4,
  WDI_AUTH_ALGO_WPA_NONE = 5,
  WDI_AUTH_ALGO_RSNA = 6,
  WDI_AUTH_ALGO_RSNA_PSK = 7,
  WDI_AUTH_ALGO_WPA3_ENT_192 = 8,
  WDI_AUTH_ALGO_WPA3_SAE = 9,
  WDI_AUTH_ALGO_OWE = 10,
  WDI_AUTH_ALGO_WPA3_ENT = 11,
  WDI_AUTH_ALGO_IHV_START = 0x80000000,
  WDI_AUTH_ALGO_IHV_END = 0xffffffff
} WDI_AUTH_ALGORITHM;
```

### Constants table (name → value → verbatim description)

| Name | Value | Exact doc text (Constants table) |
| --- | --- | --- |
| `WDI_AUTH_ALGO_UNKNOWN` | 0 | "Specifies an unknown authentication algorithm." |
| `WDI_AUTH_ALGO_80211_OPEN` | 1 | "Specifies an IEEE 802.11 Open System authentication algorithm." |
| `WDI_AUTH_ALGO_80211_SHARED_KEY` | 2 | "Specifies an IEEE 802.11 Shared Key authentication algorithm that requires the use of a pre-shared Wired Equivalent Privacy (WEP) key for the 802.11 authentication." |
| `WDI_AUTH_ALGO_WPA` | 3 | "Specifies a Wi-Fi Protected Access (WPA) algorithm. IEEE 802.1X port authorization is performed by the supplicant, authenticator, and authentication server. Cipher keys are dynamically derived through the authentication process. When the WPA algorithm is enabled, the 802.11 station only associates with an access point whose beacon or probe responses contain the authentication suite of type 1 (802.1X) within the WPA information element (IE)." |
| `WDI_AUTH_ALGO_WPA_PSK` | 4 | "Specifies a Wi-Fi Protected Access (WPA) algorithm that uses preshared keys (PSK). ... contain the authentication suite of type 2 (preshared key) within the WPA IE." |
| `WDI_AUTH_ALGO_WPA_NONE` | 5 | "This value is not supported." |
| `WDI_AUTH_ALGO_RSNA` | 6 | "Specifies an IEEE 802.11i Robust Security Network Association (RSNA) algorithm. IEEE 802.1X port authorization is performed by the supplicant, authenticator, and authentication server. ... authentication suite of type 1 (802.1X) within the Robust Security Network (RSN) IE." |
| `WDI_AUTH_ALGO_RSNA_PSK` | 7 | "Specifies an IEEE 802.11i RSNA algorithm that uses PSK. ... authentication suite of type 2 (preshared key) within the RSN IE." |
| `WDI_AUTH_ALGO_WPA3_ENT_192` | 8 | "Specifies a WPA3-Enterprise 192-bit mode algorithm." |
| `WDI_AUTH_ALGO_WPA3_SAE` | 9 | "Specifies a WPA3-Simultaneous Authentication of Equals (WPA3-SAE) algorithm." |
| `WDI_AUTH_ALGO_OWE` | 10 | "Specifies an opportunistic wireless encryption (OWE) algorithm." |
| `WDI_AUTH_ALGO_WPA3_ENT` | 11 | "Specifies a WPA3-Enterprise algorithm." |
| `WDI_AUTH_ALGO_IHV_START` | 0x80000000 | "Specifies the start of the range that specifies proprietary authentication algorithms that are developed by an IHV." |
| `WDI_AUTH_ALGO_IHV_END` | 0xffffffff | "Specifies the end of the range that specifies proprietary authentication algorithms that are developed by an IHV." |

Note: there is **no** symbol named `WDI_AUTH_ALGO_WPA3` in WDI_AUTH_ALGORITHM (that alias exists only in
the NDIS `DOT11_AUTH_ALGORITHM` enum, see §4). There is **no** `WDI_AUTH_ALGO_WPA3_ENTERPRISE`.

### WDI (non-WiFiCx) variant — `wditypes.hpp`

URL: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wditypes/ne-wditypes-_wdi_auth_algorithm

The `wditypes.h` page lists the SAME 14 names **without** explicit `= n` initializers (syntax block is a
plain bare list: `WDI_AUTH_ALGO_UNKNOWN, WDI_AUTH_ALGO_80211_OPEN, ... WDI_AUTH_ALGO_IHV_END`), and its
Constants table prints only names + descriptions with no `Value:` fields. Order is identical to the
numbered dot11wificxtypes list above, so the numbering is consistent, but the wditypes page itself
does **not** state numeric values.

---

## 2. WDI_CIPHER_ALGORITHM — WiFiCx header `dot11wificxtypes.h` (has explicit numeric values)

URL: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dot11wificxtypes/ne-dot11wificxtypes-wdi_cipher_algorithm

Syntax block (verbatim):

```cpp
typedef enum _WDI_CIPHER_ALGORITHM {
  WDI_CIPHER_ALGO_NONE = 0x00,
  WDI_CIPHER_ALGO_WEP40 = 0x01,
  WDI_CIPHER_ALGO_TKIP = 0x02,
  WDI_CIPHER_ALGO_CCMP = 0x04,
  WDI_CIPHER_ALGO_WEP104 = 0x05,
  WDI_CIPHER_ALGO_BIP = 0x06,
  WDI_CIPHER_ALGO_GCMP = 0x08,
  WDI_CIPHER_ALGO_GCMP_256 = 0x09,
  WDI_CIPHER_ALGO_CCMP_256 = 0x0a,
  WDI_CIPHER_ALGO_BIP_GMAC_128 = 0x0b,
  WDI_CIPHER_ALGO_BIP_GMAC_256 = 0x0c,
  WDI_CIPHER_ALGO_BIP_CMAC_256 = 0x0d,
  WDI_CIPHER_ALGO_WPA_USE_GROUP = 0x100,
  WDI_CIPHER_ALGO_RSN_USE_GROUP = 0x100,
  WDI_CIPHER_ALGO_WEP = 0x101,
  WDI_CIPHER_ALGO_IHV_START = 0x80000000,
  WDI_CIPHER_ALGO_IHV_END = 0xffffffff
} WDI_CIPHER_ALGORITHM;
```

| Name | Value | Exact doc text (Constants table) |
| --- | --- | --- |
| `WDI_CIPHER_ALGO_NONE` | 0x00 | "Specifies that no cipher algorithm is enabled or supported." |
| `WDI_CIPHER_ALGO_WEP40` | 0x01 | "Specifies a Wired Equivalent Privacy (WEP) algorithm, which is the RC4-based algorithm that is specified in the IEEE 802.11-2012 standard. This enumerator specifies the WEP cipher algorithm with a 40-bit cipher key." |
| `WDI_CIPHER_ALGO_TKIP` | 0x02 | "Specifies a Temporal Key Integrity Protocol (TKIP) algorithm, which is the RC4-based cipher suite that is based on the algorithms that are defined in the WPA specification and IEEE 802.11i-2004 standard. This cipher also uses the Michael Message Integrity Code (MIC) algorithm for forgery protection." |
| `WDI_CIPHER_ALGO_CCMP` | 0x04 | "Specifies an AES-CCMP algorithm, as specified in the IEEE 802.11i-2004 standard and RFC 3610. Advanced Encryption Standard (AES) is the encryption algorithm defined in FIPS PUB 197." |
| `WDI_CIPHER_ALGO_WEP104` | 0x05 | "Specifies a WEP cipher algorithm with a 104-bit cipher key." |
| `WDI_CIPHER_ALGO_BIP` | 0x06 | "Specifies a BIP cipher algorithm." |
| `WDI_CIPHER_ALGO_GCMP` | 0x08 | "Added in Windows 10, version 1607, WDI version 1.0.21.Specifies a Galois/Counter Mode Protocol (GCMP) cipher algorithm. It is the only encryption protocol supported for 802.11ad (DMG) Phy." |
| `WDI_CIPHER_ALGO_GCMP_256` | 0x09 | "Added in Windows 10, version 2004, WDI version 1.1.9.Specifies a GCMP cipher algorithm with a 256-bit cipher key." |
| `WDI_CIPHER_ALGO_CCMP_256` | 0x0a | "Added in Windows 10, version 2004, WDI version 1.1.9.Specifies an AES-CCMP algorithm with a 256-bit cipher key." |
| `WDI_CIPHER_ALGO_BIP_GMAC_128` | 0x0b | "Added in Windows 10, version 2004, WDI version 1.1.9.Specifies a Broadcast Integrity Protocol Galois Message Authentication Code (BIP-GMAC) cipher algorithm with a 128-bit cipher key." |
| `WDI_CIPHER_ALGO_BIP_GMAC_256` | 0x0c | "Added in Windows 10, version 2004, WDI version 1.1.9.Specifies a BIP-GMAC cipher algorithm with a 256-bit cipher key." |
| `WDI_CIPHER_ALGO_BIP_CMAC_256` | 0x0d | "Added in Windows 10, version 2004, WDI version 1.1.9.Specifies a Broadcast Integrity Protocol Cipher-based Message Authentication Code (BIP-CMAC) cipher algorithm with a 256-bit cipher key." |
| `WDI_CIPHER_ALGO_WPA_USE_GROUP` | 0x100 | "Specifies a Wi-Fi Protected Access (WPA) Use Group Key cipher suite. For more information about the Use Group Key cipher suite, refer to Clause 7.3.2.25.1 of the IEEE 802.11i-2004 standard." |
| `WDI_CIPHER_ALGO_RSN_USE_GROUP` | 0x100 | "Specifies a Robust Security Network (RSN) Use Group Key cipher suite. For more information about the Use Group Key cipher suite, refer to Clause 7.3.2.25.1 of the IEEE 802.11i-2004 standard." |
| `WDI_CIPHER_ALGO_WEP` | 0x101 | "Specifies a WEP cipher algorithm with a cipher key of any length." |
| `WDI_CIPHER_ALGO_IHV_START` | 0x80000000 | "Specifies the start of the range that is used to define proprietary cipher algorithms that are developed by an independent hardware vendor (IHV)." |
| `WDI_CIPHER_ALGO_IHV_END` | 0xffffffff | "Specifies the end of the range that is used to define proprietary authentication algorithms that are developed by an IHV." |

IMPORTANT: `WDI_CIPHER_ALGO_WPA_USE_GROUP` and `WDI_CIPHER_ALGO_RSN_USE_GROUP` are BOTH `0x100` per the
documented syntax block (the two names are aliases of one numeric value). Values 0x03 and 0x07 are absent
from the enum (gap 0x02 → 0x04, 0x06 → 0x08).

### WDI (non-WiFiCx) variant — `wditypes.hpp`

URL: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wditypes/ne-wditypes-_wdi_cipher_algorithm

Same 17 names, bare list with **no** numeric initializers and no `Value:` fields in the table.

---

## 3. TLV pages

Two parallel doc families exist: WDI (`/drivers/network/...`, header `Wditypes.hpp`, Win10) and
WiFiCx (`/drivers/netcx/...`, header `dot11wificxtypes.hpp`, Win11). TLV type IDs are identical in both.

### 3.1 WDI_TLV_AUTH_ALGO_LIST — TLV Type **0x3C**

- WDI: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-auth-algo-list
- WiFiCx: https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/wdi-tlv-auth-algo-list

> "WDI_TLV_AUTH_ALGO_LIST is a TLV that contains a list of authentication algorithms."
> "## TLV Type — 0x3C"
> "## Length — The size (in bytes) of the array of WDI_AUTH_ALGORITHM structures. The array must contain 1 or more elements."
> Values table: `WDI_AUTH_ALGORITHM []` — "An array of authentication algorithms."

NOT an array of UINT32: it is a packed array of `WDI_AUTH_ALGORITHM` values (each 1 byte in the
WDI_ALGO_PAIRS form; see 3.4).

### 3.2 WDI_TLV_UNICAST_CIPHER_ALGO_LIST — TLV Type **0x3E**

- WDI: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-unicast-cipher-algo-list
- WiFiCx: https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/wdi-tlv-unicast-cipher-algo-list

> "WDI_TLV_UNICAST_CIPHER_ALGO_LIST is a TLV that contains a list of unicast cipher algorithms."
> "## TLV Type — 0x3E"
> "## Length — The size (in bytes) of the array of WDI_CIPHER_ALGORITHM structures. The array must contain 1 or more elements."
> Values table: `WDI_CIPHER_ALGORITHM []` — "An array of unicast cipher algorithms."

### 3.3 WDI_TLV_MULTICAST_CIPHER_ALGO_LIST — TLV Type **0x3D**

- WiFiCx: https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/wdi-tlv-multicast-cipher-algo-list

> "WDI_TLV_MULTICAST_CIPHER_ALGO_LIST is a TLV that contains a list of multicast cipher algorithms."
> "## TLV Type — 0x3D"
> "## Length — The size (in bytes) of the array of WDI_CIPHER_ALGORITHM structures. The array must contain 1 or more elements."
> Values table: `WDI_CIPHER_ALGORITHM []` — "An array of multicast cipher algorithms."

### 3.4 WDI_TLV_UNICAST_ALGORITHM_LIST — TLV Type **0x13** (the auth+cipher PAIR list)

URL: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-unicast-algorithm-list

> "WDI_TLV_UNICAST_ALGORITHM_LIST is a TLV that contains an array of unicast data algorithm pairs."
> "## TLV Type — 0x13"
> "## Length — The size (in bytes) of the array of WDI_ALGO_PAIRS elements. The array must contain 1 or more elements."
> "**Note** WDI_ALGO_PAIRS is not a WDI structure. It is defined in the WDI TLV parser generator, and is used for documentation purposes only."
> Values: `WDI_ALGO_PAIRS[]` — "An array of authentication and cipher algorithm pairs."
> "WDI_ALGO_PAIRS consists of the following elements." → `UINT8` "Authentication algorithm as defined in WDI_AUTH_ALGORITHM." + `UINT8` "Cipher algorithm as defined in WDI_CIPHER_ALGORITHM."

So the pair TLV is a byte-packed sequence `{UINT8 auth, UINT8 cipher}` repeated — NOT UINT32s. This also
proves WDI auth/cipher enum values fit in one byte (0x00..0xFF on the wire).

### 3.5 WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST — TLV Type **0x14**

URL: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-multicast-data-algorithm-list

> "WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST is a TLV that contains an array of multicast data algorithm pairs."
> "## TLV Type — 0x14"
> Length: size (in bytes) of the array of WDI_ALGO_PAIRS elements, 1 or more elements.
> Same WDI_ALGO_PAIRS {UINT8 auth, UINT8 cipher} layout as 3.4.

### 3.6 WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST — TLV Type **0x15**

URL: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-multicast-mgmt-algorithm-list

> "WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST is a TLV that contains an array of multicast management algorithm pairs."
> "## TLV Type — 0x15"
> Length: size (in bytes) of the array of WDI_ALGO_PAIRS elements (page repeats: "The size (in bytes) of the array of algorithm pairs.").
> Same WDI_ALGO_PAIRS {UINT8 auth, UINT8 cipher} layout as 3.4.

### 3.7 WDI_TLV_STATION_CAPABILITIES — TLV Type **0x11**

URL: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-station-capabilities

> "WDI_TLV_STATION_CAPABILITIES is a TLV that contains the capabilities of a station."
> "## TLV Type — 0x11"
> "## Length — The sum (in bytes) of the sizes of all contained elements."

Values table begins (verbatim first rows): UINT32 "The scan SSID list size." / UINT32 "The desired BSSID
list size." / UINT32 "The desired SSID list size." / UINT32 "The privacy exemption list size." /
UINT32 "The key mapping table size." / UINT32 "The default key table size." / UINT32 "The maximum length
of the WEP key value." / UINT32 "The maximum number per STA default key tables." / UINT8 "Supported QoS
flags. ..." (WMM) / UINT8 FIPS/host-FIPS mode flags (`DOT11_EXTSTA_ATTRIBUTES_SAFEMODE_OID_SUPPORTED`,
`DOT11_EXTSTA_ATTRIBUTES_SAFEMODE_CERTIFIED`) / UINT8 "Specifies whether 802.11w MFP capability is
supported. Valid values are 0 (not supported) and 1 (supported)." / UINT8 auto power save / UINT8 Station
BSS List cache / UINT8 preferred-BSSID-list override / UINT32 "The maximum supported Network Offload List
size." / UINT8 HESSID tracking / UINT8 HESSID offload / UINT8 disconnected standby / UINT8 FTM initiator
/ UINT8 max STAs per FTM request / UINT8 FIPS mode ... (page continues; the full table is long).

### 3.8 WDI_TLV_STATION_ATTRIBUTES — TLV Type **0x22**

URL: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-station-attributes

> "WDI_TLV_STATION_ATTRIBUTES is a TLV that contains the attributes of a station."
> "## TLV Type — 0x22"
> "## Length — The sum (in bytes) of the sizes of all contained TLVs."
> Header: Wditypes.hpp; Min client Windows 10 / server Windows Server 2016.

Values table (verbatim, full):

| Type | Multiple TLV instances allowed | Optional | Description |
| --- | --- | --- | --- |
| WDI_TLV_STATION_CAPABILITIES | | | The station capabilities. |
| WDI_TLV_UNICAST_ALGORITHM_LIST | | X | The supported unicast algorithms. |
| WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST | | X | The supported multicast data algorithms. |
| WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST | | X | The supported multicast management algorithms. |

(this is a container: it nests the 0x11 capabilities TLV and the 0x13/0x14/0x15 pair-list TLVs)

---

## 4. DOT11_AUTH_ALGORITHM (NDIS/Win32 alias, for cross-check only)

URL: https://learn.microsoft.com/en-us/windows/win32/nativewifi/dot11-auth-algorithm

> `DOT11_AUTH_ALGO_WPA3 = 8,`
> `DOT11_AUTH_ALGO_WPA3_ENT_192 = DOT11_AUTH_ALGO_WPA3,`
> "### DOT11_AUTH_ALGO_WPA3 — Deprecated (and synonymous with WPA3ENT192). Use WPA3ENT192 instead."

i.e. the legacy NDIS name `DOT11_AUTH_ALGO_WPA3` is value 8 == `DOT11_AUTH_ALGO_WPA3_ENT_192`, same
numbering as `WDI_AUTH_ALGO_WPA3_ENT_192 = 8`.

---

## 5. AKM suites — is WPA3-Enterprise / 192-bit Suite-B AKM (00-0F-AC:5 / :8) in WDI_AUTH_ALGORITHM?

No doc page maps a `WDI_AUTH_ALGORITHM` member to an 802.11 AKM suite selector. MS documents the AKM
selectors separately in `RSNA_AKM_SUITE`:

URL: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/windot11/ne-windot11-rsna_akm_suite
(header windot11.h, Min client Windows 11 version 24H2; "The RSNA_AKM_SUITE enumeration is used in the
WDI_TLV_RSNA_AKM_SUITE TLV.")

Verbatim syntax rows that matter:

```cpp
rsna_akm_1x_sha256        = AKM_FROM_TYPE(RSNA_OUI_PREFIX, 5),
rsna_akm_psk_sha256       = AKM_FROM_TYPE(RSNA_OUI_PREFIX, 6),
rsna_akm_tdls_sha256      = AKM_FROM_TYPE(RSNA_OUI_PREFIX, 7),
rsna_akm_sae_pmk256       = AKM_FROM_TYPE(RSNA_OUI_PREFIX, 8),
rsna_akm_1x_suite_b_sha256 = AKM_FROM_TYPE(RSNA_OUI_PREFIX, 11),
rsna_akm_1x_suite_b_sha384 = AKM_FROM_TYPE(RSNA_OUI_PREFIX, 12),
rsna_akm_1x_sha384         = AKM_FROM_TYPE(RSNA_OUI_PREFIX, 23),
rsna_akm_owe               = AKM_FROM_TYPE(RSNA_OUI_PREFIX, 18),
```

with doc strings: `rsna_akm_1x_sha256` "802.1X authentication with the SHA-256 encryption algorithm.";
`rsna_akm_sae_pmk256` "Simultaneous Authentication of Equals (SAE) with a Pairwise Master Key (PMK) of
256 bits."; `rsna_akm_1x_suite_b_sha256` "Suite B Cryptography with 802.1X authentication and the SHA-256
encryption algorithm."; `rsna_akm_1x_suite_b_sha384` "Suite B Cryptography/Converged Security and Network
Architecture (CSNA) with 802.1X authentication and the SHA-384 encryption algorithm."

Consequences (all doc-grounded):
- `00-0F-AC:5` = `rsna_akm_1x_sha256` (WPA3-Enterprise 802.1X-SHA256); `00-0F-AC:8` = `rsna_akm_sae_pmk256`
  (WPA3-Personal SAE). So ":8" is SAE, NOT 192-bit Suite-B. The 192-bit Suite-B AKM is `00-0F-AC:12`
  (there is also `:11`, `rsna_akm_1x_suite_b_sha256`).
- In `WDI_AUTH_ALGORITHM`, the nearest members are `WDI_AUTH_ALGO_WPA3_ENT_192 = 8` ("Specifies a
  WPA3-Enterprise 192-bit mode algorithm.") and `WDI_AUTH_ALGO_WPA3_ENT = 11` ("Specifies a
  WPA3-Enterprise algorithm.") — but these are WDI auth *algorithm* identifiers consumed by
  `WDI_TLV_AUTH_ALGO_LIST` / `WDI_TLV_UNICAST_ALGORITHM_LIST`, not AKM selectors, and the docs give no
  numeric equivalence between them and any `00-0F-AC:x`.
- WiFiCx exposes the real AKM selectors as TLVs: `WDI_TLV_RSNA_AKM_SUITE` (TLV Type 0x205,
  https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/wdi-tlv-rsna-akm-suite) and
  `WDI_TLV_RSNA_AKM_CIPHER_SUITE` (TLV Type 0x209,
  https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/wdi-tlv-rsna-akm-cipher-suite), both
  min client Windows 11 version 24H2.
- Related WiFiCx note (WPA3 SoftAP): "AKM 0xac0f08 (RSNA_AKM_SAE_PMK256) is the only AKM supported for
  WPA3 SoftAP." — https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/wificx-wpa3-softap
  (same page also: "The WDI_TLV_AUTH_ALGO_LIST TLV might include WDI_AUTH_ALGO_WPA3_SAE if the driver
  indicates support for WPA3 SoftAP.")
- WPA3-SAE capability signaling (WDI): driver puts `WDI_AUTH_ALGO_WPA3_SAE` in
  `WDI_TLV_STATION_ATTRIBUTES :: WDI_TLV_UNICAST_ALGORITHM_LIST` and `:: WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST`,
  plus `SAEAuthenticationSupported` in `WDI_TLV_INTERFACE_ATTRIBUTES` and `MFPCapable` in
  `WDI_TLV_STATION_ATTRIBUTES` — https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wpa3-sae-authentication

---

## 6. Name mismatches / 404s (the names in the task brief do not exist as Learn pages)

HTTP 404 from learn.microsoft.com origin for:

- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-auth-algorithm-list  → 404
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-cipher-algorithm-list → 404
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-auth-algorithm-pair-list → 404
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-cipher-algo-list → 404
- https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/wdi-tlv-cipher-algo-list → 404
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-multicast-data-algo-list → 404
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-multicast-mgmt-algo-list → 404
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-auth-cipher-pair-list → 404
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-auth-cipher-algo-pair-list → 404
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/wdi-tlv-unicast-algo-list → 404
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dot11wificxtypes/ne-dot11wificxtypes-rsna_akm_suite → 404
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dot11wificxtypes/ne-dot11wificxtypes-wdi_rsna_akm_suite → 404

Correct names to use: `WDI_TLV_AUTH_ALGO_LIST` (0x3C), `WDI_TLV_UNICAST_CIPHER_ALGO_LIST` (0x3E),
`WDI_TLV_MULTICAST_CIPHER_ALGO_LIST` (0x3D), `WDI_TLV_UNICAST_ALGORITHM_LIST` (0x13),
`WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST` (0x14), `WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST` (0x15).

## 7. Quick TLV-type → id table (only pages actually fetched)

| TLV | Type | Source page |
| --- | --- | --- |
| WDI_TLV_STATION_CAPABILITIES | 0x11 | /drivers/network/wdi-tlv-station-capabilities |
| WDI_TLV_UNICAST_ALGORITHM_LIST | 0x13 | /drivers/network/wdi-tlv-unicast-algorithm-list |
| WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST | 0x14 | /drivers/network/wdi-tlv-multicast-data-algorithm-list |
| WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST | 0x15 | /drivers/network/wdi-tlv-multicast-mgmt-algorithm-list |
| WDI_TLV_STATION_ATTRIBUTES | 0x22 | /drivers/network/wdi-tlv-station-attributes |
| WDI_TLV_AUTH_ALGO_LIST | 0x3C | /drivers/network/wdi-tlv-auth-algo-list + /drivers/netcx/wdi-tlv-auth-algo-list |
| WDI_TLV_MULTICAST_CIPHER_ALGO_LIST | 0x3D | /drivers/netcx/wdi-tlv-multicast-cipher-algo-list |
| WDI_TLV_UNICAST_CIPHER_ALGO_LIST | 0x3E | /drivers/network/wdi-tlv-unicast-cipher-algo-list + /drivers/netcx/wdi-tlv-unicast-cipher-algo-list |
| WDI_TLV_CONNECTION_SETTINGS | 0x3F | /drivers/network/wdi-tlv-connection-settings |
| WDI_TLV_RSNA_AKM_SUITE | 0x205 | /drivers/netcx/wdi-tlv-rsna-akm-suite |
| WDI_TLV_RSNA_AKM_CIPHER_SUITE | 0x209 | /drivers/netcx/wdi-tlv-rsna-akm-cipher-suite |

No page fetched documents a single monolithic table of all TLV type IDs; each TLV page carries its own
"## TLV Type" line.
