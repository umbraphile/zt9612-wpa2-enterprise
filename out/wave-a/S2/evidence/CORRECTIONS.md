# S2 — parent re-verification corrections

The parent re-read the bytes and disassembled the cited addresses independently.
Corrections to worker sub-reports:

1. Counts of the three static capability arrays are **22, 22, 3**, not 5, 5, 2.
   - `0x8d714 mov r12d,1`; `0x8d75a lea r8d,[r12+0x15]` = 0x16 = 22; `0x8d789 lea r11d,[r12+2]` = 3.
   - `0x8d832` stores 22 to `[rbx+0xc0]`; `0x8d840` stores 22 to `[rbx+0xd8]`; `0x8d847` stores 3 to `[rbx+0xf0]`.
   - Array sizes confirm it: 22*8 = 0xb0 (0xfc090..0xfc140), 22*8 = 0xb0 (0xfc140..0xfc1f0), 3*8 = 0x18 (0xfc1f0..0xfc208).
2. Element storage is 8 bytes: two UINT32 `(auth, cipher)`; the list pointers are 0x1400fc090 / 0x1400fc140 / 0x1400fc1f0.
3. Single-TLV "0x3e builder" at `0xa310c` / descriptor `0xdaf78` is NOT verified: record at 0xdaf60 has tid 0x0008 at +0x10, not 0x3e; r8d=0x3e passed to the helper is not proven to be a wire TLV id. Do not rely on that claim. The real 0x3c/0x3d/0x3e occurrences are in task descriptors `0x1400da6e0` and `0x1400d9840`.
4. OID table: the handler pointer for `OID_WDI_GET_ADAPTER_CAPABILITIES` (name file 0xfb8b8) is the qword at name_fo+0x70 = file 0xfb928 = 0x14008e100 (not the field at name_fo-0x10, which is a TLV parse/validation callback of the previous entry).
