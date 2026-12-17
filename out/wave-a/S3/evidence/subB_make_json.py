import pefile, json, os, subprocess

PE = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
EV = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
OBJ = r"C:/Program Files/LLVM/bin/llvm-objdump.exe"
pe = pefile.PE(PE, fast_load=True)

def off(rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

# fix schema file header line
p = os.path.join(EV, 'subB_tlv_schema_0x87.txt')
t = open(p, encoding='utf-8').read()
t = t.replace("record rva 0xfdbb0 (file_off 0xfdbb0-0x1a00=0xe3bb0? see note):",
              "record rva 0xfdbb0 (file_off 0xfc1b0, .data):")
open(p, 'w', encoding='utf-8').write(t)

# raw-byte verification listing of the key branches
wins = [(0x140090f05, 0x140090f30, 'SAERequestType switch head'),
        (0x140091112, 0x140091160, 'case 0 commit: size computation'),
        (0x140091185, 0x140091215, 'group switch + length caps'),
        (0x1400910c4, 0x1400910e0, 'case 1 confirm: alloc size'),
        (0x140091236, 0x140091289, 'case 1 confirm: output build'),
        (0x140090f69, 0x140090fb0, 'common exit: KeSetEvent/spinlock')]
out = []
for a, b, lab in wins:
    o = subprocess.run([OBJ, '--arch-name=x86-64', '-d', '--x86-asm-syntax=intel',
                        '--start-address=%d' % a, '--stop-address=%d' % b,
                        '--adjust-vma=0x140000000', PE], capture_output=True, text=True).stdout
    out.append('==== %s  [%#x..%#x]' % (lab, a, b))
    out += [l for l in o.splitlines() if l.startswith('1400')]
open(os.path.join(EV, 'subB_verify_raw.txt'), 'w', encoding='utf-8').write('\n'.join(out) + '\n')

def fo(rva):
    return hex(off(rva))

C = []
def cmp(func, instr, ins, const, tgt, meaning):
    C.append(dict(func_rva=hex(func), instr_rva=hex(instr), file_offset=fo(instr), instr=ins,
                  const=const, branch_target=(hex(tgt) if tgt else ''), meaning=meaning))

H = 0x90e80
cmp(H, 0x90ed2, 'mov rdi, qword ptr [rdi + 0x190]', '0x190', '', 'handler reads parsed TLV params pointer from WDI message object (msg+0x190); if NULL -> 0xc000000d')
cmp(H, 0x90ee2, 'lea r14, [rbp + 0x7d6948]', '0x7d6948', '', 'adapter SAE staging area: ptr @+0x7d6948, len @+0x7d6950')
cmp(H, 0x90f05, 'mov ecx, dword ptr [rdi + 0xc]', 'SAERequestType @struct+0xc', '', 'switch on WDI_SAE_REQUEST_TYPE parsed from WDI_TLV_SAE_REQUEST_TYPE (0x14f)')
cmp(H, 0x90f0a, 'je', 'case 0', 0x140091112, 'SAERequestType==0 WDI_SAE_REQUEST_TYPE_COMMIT_REQUEST')
cmp(H, 0x90f13, 'je', 'case 1', 0x14009108a, 'SAERequestType==1 WDI_SAE_REQUEST_TYPE_CONFIRM_REQUEST')
cmp(H, 0x90f1c, 'je', 'case 2', 0x14009103b, 'SAERequestType==2 WDI_SAE_REQUEST_TYPE_FAILURE -> log + 0xc0000001')
cmp(H, 0x90f25, 'je', 'case 3', 0x140090fe9, 'SAERequestType==3 WDI_SAE_REQUEST_TYPE_SUCCESS -> log "Invalid SAERequestType" + 0xc000000d')
cmp(H, 0x90f64, 'call 0x1400a7a71', '0x1400c6710 / 0x1400ceb30', '', 'default (>3, incl. 4=COMMIT_REQUEST_H2E): log "[%s][SAE] Invalid SAERequestType: %d"')
cmp(H, 0x90f69, 'mov esi, 0xc000000d', 'STATUS_INVALID_PARAMETER', '', 'default error status')
cmp(H, 0x90f7a, 'call qword ptr [rip+0x42268] -> ntoskrnl!KeSetEvent', 'event @adapter+0x7d6918', '', 'handler signals the SAE event: the waiter (0x7e754) picks the staged buffer')
cmp(H, 0x90f8a, 'call KeAcquireSpinLockRaiseToDpc (0x1400d32f0)', 'spinlock @adapter+0x7d6938', '', 'spinlock protects pending flag +0x7d6930')
cmp(H, 0x90f96, 'mov byte ptr [rbp + 0x7d6930], 0x0', 'flag=0', '', 'clears SAE pending flag under spinlock')
cmp(H, 0x90fa0, 'call KeReleaseSpinLock (0x1400d32e8)', '', '', 'releases spinlock')
cmp(H, 0x9103b, 'case 2', '0xc0000001 (STATUS_UNSUCCESSFUL)', 0x140090f6e, 'FAILURE: only logs "SAERequestType: %d, SAEStatus: %d" (status @struct+0x80), no buffer built')
cmp(H, 0x90fe9, 'case 3', '0xc000000d', 0x140090f6e, 'SUCCESS value rejected as invalid request type')
cmp(H, 0x910c4, 'mov ebx, dword ptr [rdi + 0x68]', 'len(WDI_TLV_SAE_CONFIRM)', '', 'confirm output size = 2 + confirm_len')
cmp(H, 0x9114c, 'mov ecx, dword ptr [rdi + 0x18]', 'scalar len', '', 'commit output size = 2 + scalar_len + element_len (+ token_len if flag bit0)')
cmp(H, 0x9115f, 'mov eax, dword ptr [rdi + 0x10]; test al, 0x1', 'bit0 = ANTI_CLOGGING_TOKEN TLV present', '', 'optional token added to commit output')
cmp(H, 0x91171, 'cmp qword ptr [rdi + 0x20], rsi', 'NULL', 0x140090f69, 'commit: scalar pointer must be non-NULL')
cmp(H, 0x9117b, 'cmp qword ptr [rdi + 0x38], rsi', 'NULL', 0x140090f69, 'commit: element pointer must be non-NULL')
cmp(H, 0x91185, 'movzx ecx, word ptr [rdi + 0x14]', 'FINITE_CYCLIC_GROUP', '', 'switch on SAE group id (WDI_TLV_SAE_FINITE_CYCLIC_GROUP)')
cmp(H, 0x91189, 'sub ecx, 0x13', '19 (0x13)', 0x1400911f8, 'group 19 (NIST P-256) -> scalar<=0x42 (66), element<=0x85 (0x42+0x43)')
cmp(H, 0x9118e, 'sub ecx, 0x1', '20 (0x14)', 0x1400911ec, 'group 20 (P-384) -> scalar<=0x80, element<=0x100')
cmp(H, 0x91193, 'cmp ecx, 0x1', '21 (0x15)', 0x1400911e0, 'group 21 (P-521) -> scalar<=0xc0, element<=0x180')
cmp(H, 0x911b2, 'call 0x1400a7a71', '0x1400cea60 "[%s][SAE] Unsupported GroupID: %d"', 0x140090f69, 'other group ids rejected with STATUS_INVALID_PARAMETER')
cmp(H, 0x91200, 'cmp dword ptr [rdi + 0x18], eax; ja', 'scalar_len > group cap', 0x140090f69, 'scalar length upper-bound check')
cmp(H, 0x91209, 'cmp dword ptr [rdi + 0x30], ecx; ja', 'element_len > group cap', 0x140090f69, 'element length upper-bound check')
cmp(H, 0x910d7, 'call 0x1400894cc', 'rcx=0x1400cea10 "WDI_OID_SET_SAE_AUTH_PARAMS"', '', 'computes pool tag from OID name string')
cmp(H, 0x910e7, 'call 0x1400897b8 -> 0x14009b3f9 -> NDIS!NdisAllocateMemoryWithTagPriority', 'size=ebx, out=&adapter+0x7d6948', 0x140090f6e, 'allocates staged buffer, stores ptr/len into adapter+0x7d6948/0x7d6950')
cmp(H, 0x9110d, 'jmp 0x140091284', '', 0x140091284, 'commit: memcpy(0xa81c0) element bytes')
cmp(H, 0x91229, 'call 0x1400897b8', 'size=2+confirm_len', 0x140090f6e, 'confirm: alloc staged buffer')
cmp(H, 0x91242, 'mov word ptr [rcx], ax', 'word [rdi+0x60] (WDI_TLV_SAE_SEND_CONFIRM)', '', 'confirm output byte0..1 = send_confirm')
cmp(H, 0x9126f, 'call 0x1400a81c0 (memcpy)', 'rdi+0x68 len, rdi+0x70 ptr', '', 'confirm: output[2..] = confirm value')
cmp(0x77044, 0x77073, 'mov dword ptr [rcx], 0x4', '4', '', 'WDI_AUTH_ALGO_WPA3_SAE(9) and WPA3_ENT_192(8) map to internal auth 4; WPA(3)/RSNA(6)->3; OWE(10)/WPA3_ENT(11)->8; OPEN/SHARED/PSK/NONE(1,2,4,5,7)->0')
cmp(0x756ec, 0x75866, 'cmp dword ptr [rbx + 0x38], 0x4 ; mov al, 0x8', 'AKM suite selector 8 (00-0f-ac-08 SAE)', 0x140075870, 'RSN IE AKM = SAE only when internal auth == 4 (WPA3-SAE connect)')
cmp(0x75968, 0x75bd7, 'lea rcx,[rip + 0x50162]', '0x1400c5d40 "===> WLAN_CIPHER_SUITE_CCMP with SAE (WPA3-Personal)"', '', 'connect: internal auth==4 & cipher 0xfac04(CCMP) -> log + force cipher 0xfac08 (GCMP)')
cmp(0x75968, 0x75866 - 0x0, '', '', '', '')
C.pop()
cmp(0x58ba4, 0x58beb, 'cmp r8, 0x1e; jb', 'len >= 30 (802.11 auth frame min)', 0x140058c95, 'auth frame length check')
cmp(0x58ba4, 0x58c05, 'cmp byte ptr [rdx + 0x27], 0', 'state byte', 0x140058c95, 'authentication-state object [ctx+0xce8] must have byte 0x27 == 0')
cmp(0x58ba4, 0x58c41, 'movzx r9d, word ptr [rdx + 0x14]', 'expected auth algo @state+0x14; expected trans @state+0x16', '', 'compares with frame: auth algo = frame+0x18, trans = frame+0x1a, status = frame+0x1c')
cmp(0x58ba4, 0x58c5a, 'cmp r15d, 0x3', '3 = SAE auth algorithm', 0x140058cb9, 'SAE special-case: trans seq must be >= expected and <= 2')
cmp(0x58ba4, 0x58e1f, 'cmp word ptr [rdx + 0x14], 0x3', '3 (SAE)', 0x140058e57, 'SAE branch after successful auth status')
cmp(0x58ba4, 0x58e26, 'cmp r14d, 0x2', 'trans == 2 (confirm)', 0x140058e6b, 'only SAE transaction 2 (confirm) can raise "peer confirmed"')
cmp(0x58ba4, 0x58e3a, 'lea rcx,[rip+0x6846f]', '0x1400c12b0 "[INFO]%s: SAE peer confirmed"', '', 'logs SAE peer confirmed')
cmp(0x58ba4, 0x58e4d, 'lea r15d,[r14-0x1]; mov byte [rax+0x28], r15b', '1', '', 'sets state+0x28 = 1 (SAE peer-confirmed flag)')
cmp(0x58ba4, 0x58e78, 'call 0x14007f85c', 'rcx=[rbx+0x3b0], rdx=frame, r8=len', '', 'hands the auth frame to the mgmt/auth reply path (which reaches SAE tx function 0x7e754)')
cmp(0x5b900, 0x5b963, 'mov ecx, r15d; and ecx, 0xf0', 'fc & 0xf0', '', 'management frame subtype dispatch from frame control word at [frame]')
cmp(0x5b900, 0x5b9ab, 'cmp ecx, 0x10', '0xb0 (subtype 11 = Authentication)', 0x14005ba8c, '0x10+0x20+0x20+0x30+0x20+0x10+0x10+0x10 == 0xb0 -> unique call site of 0x58ba4')
cmp(0x5b900, 0x5ba96, 'call 0x140058ba4', '', '', 'the ONLY caller of 0x58ba4')
cmp(0x8520c, 0x8527e, 'mov ecx, dword ptr [rbx + 0x170]; cmp ecx, 0xb', 'state 0xb', 0x14008550d, 'SAE state machine: state 0xb = idle/not-started -> return')
cmp(0x8520c, 0x8528d, 'cmp esi, 0xd', 'status code 13', 0x1400852eb, 'auth frame status handling (13 -> state transition, 0 -> transaction check, other -> indication)')
cmp(0x8520c, 0x85463, 'cmp dword ptr [rbx + 0x30], 0x4', 'substate 4', 0x1400854e7, 'SAE confirm-wait sub-state')
cmp(0x8520c, 0x8546f, 'cmp ax, si (si = 1)', 'expected trans 1 (commit)', 0x140085498, 'expected SAE transaction number 1 = commit')
cmp(0x8520c, 0x85498, 'cmp ax, cx (cx = 2)', 'expected trans 2 (confirm)', 0x1400854d7, 'expected SAE transaction number 2 = confirm')
cmp(0x8520c, 0x854d9, 'lea rcx,[rip+0x43d10]', '0x1400c91f0 "SAE: Unexpected auth transaction number: %u"', '', 'unexpected SAE transaction number')
cmp(0x8520c, 0x854b9, 'mov qword ptr [rbp + 0x7d6968], rax', 'adapter+0x7d6968 / +0x7d6970', '', 'stages confirm response ptr/len in adapter SAE block, sets +0x7d6974 state')
cmp(0x8520c, 0x85508, 'call 0x140075098', '', '', 'reports/indicates SAE state to WDI')
cmp(0x7f85c, 0x7f8be, 'cmp cx, 0xb0', 'fc & 0xfc == 0xb0', 0x14007f8d0, 'authentication frame -> call 0x8520c (SAE transaction handler)')
cmp(0x7e754, 0x7e8d5, 'cmp r14d, 0x4', 'type 4 = SAE frame', 0x14007e9b7, 'SAE path in mgmt tx: waits for OID_WDI_SET_SAE_AUTH_PARAMS data')
cmp(0x7e754, 0x7e935, 'mov byte ptr [rdi + 0x7d6930], 0x1', 'pending flag=1', '', 'marks SAE request pending before waiting')
cmp(0x7e754, 0x7e951, 'call 0x14008b260', 'edx=0xa, event @adapter+0x7d6918', '', 'KeWaitForSingleObject with timeout 10 s (0x8b260 -> ntoskrnl!KeWaitForSingleObject) for the OID handler to supply params')
cmp(0x7e754, 0x7e998, 'mov word ptr [rsi], r14w', 'fw msg type 1/2', '', 'wraps staged buffer into firmware message and sends it via ops->[0x138]')
cmp(0x7543c, 0x75471, 'call qword ptr [rip+0x5dd71] -> KeSetEvent', 'event @adapter+0x7d6918', '', 'SAESemaphore release: sets SAE event if pending flag set, logs "SAESemaphore released"')
cmp(0x914a0, 0x916a2, 'call 0x14007708c', 'cipher', '', 'TASK_CONNECT handler: WDI cipher -> internal cipher suite (0xfac04 = CCMP)')
cmp(0x914a0, 0x91687, 'call 0x140077044', 'raw WDI auth algo -> internal', '', 'TASK_CONNECT handler: converts WDI_AUTH_ALGORITHM to internal value')
cmp(0xa6407, 0xa6407, 'lea rax,[rip+0x37252]', '0x1400dd660 "WDI_TLV_SAE_INDICATION_TYPE"', '', 'TLV-name resolver leaf; reached from jump table 0xdf2f8 entry TLV id 0x14b')
cmp(0xa54a0, 0xa54a5, 'cmp ecx, eax', 'ecx = WDI TLV type id', '', 'entry of the id->name switch function (leaf, no prologue)')

functions = [
 dict(begin='0x90e80', end='0x9128e', role='OID_WDI_SET_SAE_AUTH_PARAMS (0xe4400087) SET handler: switch SAERequestType 0=commit/1=confirm -> builds SAE params buffer, allocs via NdisAllocateMemoryWithTagPriority, stores at adapter+0x7d6948/+0x7d6950, KeSetEvent(event+0x7d6918); 2/3/other -> status error'),
 dict(begin='0x8dc30?', end='-', role='') ,
]
functions = [
 dict(begin='0x90e80', end='0x9128e', role='WDI OID 0x87 SET handler (WDI_OID_SET_SAE_AUTH_PARAMS): switch SAERequestType {0=commit,1=confirm}; commit: validates group 19/20/21 + scalar/element caps, layout u16 group|token|scalar|element; confirm: layout u16 send_confirm|confirm; allocates staged buffer (0x894cc tag, 0x897b8=NdisAllocateMemoryWithTagPriority), stores ptr/len at adapter+0x7d6948/+0x7d6950, signals event adapter+0x7d6918 (KeSetEvent) and clears flag +0x7d6930 under spinlock +0x7d6938'),
 dict(begin='0x894cc', end='0x89533', role='derives a 4-byte pool tag from a name string (used for the SAE params allocation)'),
 dict(begin='0x897b8', end='0x89809', role='allocate buffer with tag: ->0x9b3f9->NDIS!NdisAllocateMemoryWithTagPriority, stores ptr to *r8, updates counters 0x14020be80/0x14020be88'),
 dict(begin='0x89b80', end='0x89baa', role='free tagged buffer: ->0x9b3f3->NDIS!NdisFreeMemory(ptr, size, 0)'),
 dict(begin='0x8b260', end='0x8b2c7', role='wait-for-event with timeout in seconds (edx seconds), ->ntoskrnl!KeWaitForSingleObject; returns 0 or 0xc0000001'),
 dict(begin='0x87b34', end='0x87c96', role='adapter init: KeInitializeEvent for +0x7d68e0/+0x7d6978/+0x7d6900/+0x7d6918, KeInitializeSpinLock(+0x7d6938), clears +0x7d6930 (SAE sync block init)'),
 dict(begin='0x7543c', end='0x754be', role='"SAESemaphore released": under spinlock +0x7d6938, if pending flag +0x7d6930 != 0 -> KeSetEvent(+0x7d6918) and clear flag; logs [%s]SAESemaphore released'),
 dict(begin='0x754c0', end='0x755cf', role='mutex-guarded helper (KeWaitForSingleObject/KeReleaseMutex on [sta+0x230]+0x58): releases SAE semaphore (0x7543c) and calls 0x8461c(...,3,...)'),
 dict(begin='0x755d0', end='0x756ea', role='similar mutex-guarded helper calling 0x8461c with a caller-supplied type'),
 dict(begin='0x756ec', end='0x758d5', role='RSN/WPA IE builder for connect: switch on raw WDI auth (3=WPA,4=WPA_PSK -> WPA IE 0xdd; 6=RSNA,7=RSNA_PSK,8,9=WPA3_SAE -> RSN IE 0x30); AKM selector = 8 (SAE) iff internal auth [rbx+0x38]==4, else 2 (PSK) or 6 (PSK-SHA256 when +0x15c==1); MFP caps bits'),
 dict(begin='0x75968', end='0x75e75', role='"IHV_Infra_Set_Connect": builds connect params; if cipher==0xfac04 (CCMP) and internal auth==4 -> logs "WLAN_CIPHER_SUITE_CCMP with SAE (WPA3-Personal)", forces cipher 0xfac08 (GCMP); hardcoded RSN IE templates 0xd74b0 (PSK, 00-0f-ac-02) and 0xd74c8 (SAE, 00-0f-ac-08 + BIP) used when no RSN IE supplied'),
 dict(begin='0x77044', end='0x7708b', role='WDI_AUTH_ALGORITHM -> internal auth mapping: 1,2,4,5,7->0; 3,6->3; 8(WPA3_ENT_192),9(WPA3_SAE)->4; 10(OWE),11(WPA3_ENT)->8; other->8'),
 dict(begin='0x7708c', end='0x77167', role='WDI_CIPHER_ALGORITHM -> internal cipher suite (0xfac00/01/02/04/05/06/08/09/0a/0b/0c/0d)'),
 dict(begin='0x914a0', end='0x91ae1', role='OID_WDI_TASK_CONNECT handler (record 0xfc680): parses TLVs, fills internal connect struct (privacy +0x34, internal auth +0x38, cipher +0x3c, raw WDI auth +0x48, RSN IE +0x54/+0x154), calls 0x75968'),
 dict(begin='0x58ba4', end='0x58e82', role='Authentication frame handler (mlme.c): validates len>=30, BSSID vs state+0x58, auth algo/trans vs state+0x14/+0x16; alg==3 (SAE) allows trans in (expected..2]; handles non-zero status ("denied authentication"); on alg==3 && trans==2 && expected!=2 logs "SAE peer confirmed" and sets state+0x28=1; forwards frame to 0x7f85c'),
 dict(begin='0x5b900', end='0x5bb07', role='802.11 management RX dispatcher: switch (frame_control & 0xf0); 0xb0 (Authentication subtype) -> 0x58ba4 (only caller)'),
 dict(begin='0x7f85c', end='0x7f93d', role='per-frame auth handler (after auth state check): fc&0xfc==0xb0 -> 0x8520c (SAE transaction FSM); deauth/disassoc cases -> 0x7f1b4 / 0x7f2fc'),
 dict(begin='0x8520c', end='0x8552e', role='SAE auth-frame transaction state machine: status 0xd/0/other, expected trans 1 (commit) or 2 (confirm), "SAE: Unexpected auth transaction number", stages response ptr/len at adapter+0x7d6958/60/68/70 and state +0x7d6974, calls 0x75098 to indicate to WDI'),
 dict(begin='0x7e754', end='0x7ea37', role='SAE/mgmt auth frame send: for SAE(type 4) sets pending flag +0x7d6930=1, waits on event +0x7d6918 (0x8b260, timeout 10 s), takes staged buffer +0x7d6948, wraps into fw msg (u16 1/2 + payload), sends via ops->[0x138], frees'),
 dict(begin='0x83a0?', end='-', role=''),
]
functions = [f for f in functions if '?' not in f['begin']] + [
 dict(begin='0xa37e0', end='0xa3812', role='TLV parse stub for OID 0x87: calls 0xa7234(oid=0x87, table=0x1400db7a8, out_size=0x88)'),
 dict(begin='0xa7234', end='0xa73a7', role='generic parse wrapper: validates, calls 0xa67b0 (table-driven TLV parse into the 0x88-byte parsed params struct)'),
 dict(begin='0xa67b0', end='0xa6aae', role='generic WDI TLV parser: table header {entries_ptr,count,size}, per-TLV descriptor check (min/max/optional/sub-table), 3 passes; recurses via 0xa6ab0/0xa3ed8'),
 dict(begin='0xa2e40', end='0xa2e8a', role='free parsed TLV params (releases pointer members, memset 0x88) - record ptr2'),
 dict(begin='0xa54a0', end='0xa67ae', role='WDI TLV type id -> name string resolver (switch with jump table 0xdf2f8 for ids 0x10e..0x16c); SAE names at ids 0x14b..0x157; no references from .text (no call/lea/pointer) -> diagnostic/dead helper, not used by parse/serialize'),
]

findings = [
 {"claim": "Handler 0x90e80 (OID_WDI_SET_SAE_AUTH_PARAMS, id 0xe4400087) не парсит TLV сам: он получает уже разобранную 0x88-байтовую структуру из [msg+0x190]. Схема TLV этого OID - таблица 0xdb7a8 (5 записей, размер структуры 0x88): 0x14f REQUEST_TYPE -> +0xc; 0x150 COMMIT_REQUEST -> +0x10 (подтаблица 0xd9610: 0x152 FINITE_CYCLIC_GROUP -> +4, 0x153 SCALAR -> +8, 0x154 ELEMENT -> +0x20, 0x155 ANTI_CLOGGING_TOKEN -> +0x38); 0x151 CONFIRM_REQUEST -> +0x60 (подтаблица 0xd9650: 0x156 SEND_CONFIRM -> +0, 0x157 CONFIRM -> +8); 0x14c STATUS -> +0x80. Смещения подтаблиц + базовый offset дают в точности поля, которые читает handler (group@0x14, scalar len@0x18/ptr@0x20, element len@0x30/ptr@0x38, token len@0x48/ptr@0x50, send_confirm@0x60, confirm len@0x68/ptr@0x70, status@0x80).",
  "evidence": "record @0xfdbb0: +0x60=0x1400a37e0, +0x68=0x1400a2e40, +0x70=0x88, +0x78=0x140090e80; 0xa37e0: mov r8d,0x87; mov [rsp+0x28],0x88; lea r9,[rip+0x37fa6] -> 0x1400db7a8; call 0xa7234 -> 0xa67b0, который читает word [rsi+8]=count, word [rsi+0xa]=size и записи по 0x18 байт (tlv_id@+0x10, struct_off@+0x12). Расшифровка: subB_tlv_schema_0x87.txt; листинги subB_func_a7234.txt, subB_func_a67b0.txt, subB_handler_90e80.txt.",
  "confidence": "high"},
 {"claim": "Проверки SAERequestType: принимаются только 0 (COMMIT_REQUEST) и 1 (CONFIRM_REQUEST). 2 (WDI_SAE_REQUEST_TYPE_FAILURE) - только логируется '[SAE] SAERequestType: %d, SAEStatus: %d' и возвращается 0xC0000001; 3 (WDI_SAE_REQUEST_TYPE_SUCCESS) логируется как 'Invalid SAERequestType: %d, SAEStatus: %d' и даёт 0xC000000D; значения >3 (включая 4 = COMMIT_REQUEST_H2E) -> 'Invalid SAERequestType: %d' и 0xC000000D. То есть H2E-commit (id 4) не поддерживается, а SUCCESS-запрос отвергается как ошибка параметров.",
  "evidence": "0x90f05..0x90f25: cmp/sub цепочка по [rdi+0xc]; строки 0x1400cea30/0xcea90/0xceb00/0xceac0/0xceb30 (subB_parse.py); значения enum WDI_SAE_REQUEST_TYPE (0=COMMIT_REQUEST,1=CONFIRM_REQUEST,2=FAILURE,3=SUCCESS,4=COMMIT_REQUEST_H2E) - Microsoft wditypes docs; raw-байты в subB_verify_raw.txt.",
  "confidence": "high"},
 {"claim": "Ветка COMMIT_REQUEST: проверяет ненулевые указатели scalar ([rdi+0x20]) и element ([rdi+0x38]); switch по FINITE_CYCLIC_GROUP ([rdi+0x14]): 19 -> скаляр <= 0x42 (66), элемент <= 0x85 (0x42+0x43); 20 -> 0x80/0x100; 21 -> 0xc0/0x180; иной GroupID -> '[SAE] Unsupported GroupID: %d' + STATUS_INVALID_PARAMETER. Итоговый буфер: u16 group, [anti-clogging token если установлен бит0 флагов +0x10], scalar, element; размер 2+scalar_len+element_len(+token_len).",
  "evidence": "0x9114c..0x91289: расчёт размера, cmp qword [rdi+0x20]/[rdi+0x38], 0, sub ecx,0x13/1/1 -> наборы констант 0x42/0x85, 0x80/0x100, 0xc0/0x180; сравнения cmp [rdi+0x18],eax и cmp [rdi+0x30],ecx; memcpy 0xa81c0 три раза. subB_handler_90e80.txt, subB_verify_raw.txt.",
  "confidence": "high"},
 {"claim": "Ветка CONFIRM_REQUEST: размер = 2 + [rdi+0x68]; в буфер пишется u16 из [rdi+0x60] (WDI_TLV_SAE_SEND_CONFIRM), затем [rdi+0x68] байт из [rdi+0x70] (WDI_TLV_SAE_CONFIRM). В отличие от commit, нет проверки ненулевого указателя [rdi+0x70] (полагается на парсер TLV).",
  "evidence": "0x910c4: mov ebx,[rdi+0x68]; add ebx,2; 0x91229 call 0x897b8; 0x91242 mov [rcx],ax (word [rdi+0x60]); 0x911262..0x9126f memcpy(len [rdi+0x68], ptr [rdi+0x70]). subB_handler_90e80.txt.",
  "confidence": "high"},
 {"claim": "Буфер выделяется не на стеке, а через пул с тегом, вычисленным из строки имени OID 'WDI_OID_SET_SAE_AUTH_PARAMS' (0x894cc), и кладётся в adapter+0x7d6948 (длина в +0x7d6950). Перед этим ранее лежащий буфер освобождается (0x89b80 -> NdisFreeMemory). Аллокация: 0x897b8 -> 0x9b3f9 -> IAT 0x1400d3100 = NDIS!NdisAllocateMemoryWithTagPriority (приоритет 0x10).",
  "evidence": "0x90ee2..0x90eff (free + zero), 0x910c7/0x9110c7 lea rcx,'WDI_OID_SET_SAE_AUTH_PARAMS'; call 0x894cc; mov edx,eax; call 0x897b8; subB_imports.py вывод: 0xd3100=('NDIS.SYS','NdisAllocateMemoryWithTagPriority'), 0xd3080=('NDIS.SYS','NdisFreeMemory').",
  "confidence": "high"},
 {"claim": "Синхронизация: на общем выходе handler вызывает KeSetEvent(event = adapter+0x7d6918, 0, FALSE), затем под KeAcquireSpinLockRaiseToDpc/KeReleaseSpinLock (спинлок adapter+0x7d6938) сбрасывает флаг adapter+0x7d6930. Тот же event/флаг используются как семафор SAE: 0x7543c ('SAESemaphore released') тоже делает KeSetEvent, а 0x7e754 (отправка SAE auth-кадра) ставит флаг=1 и ждёт этот event через 0x8b260 (ntoskrnl!KeWaitForSingleObject, таймаут 10 с в секундах), затем забирает буфер и отправляет его в прошивку (0x9abec/ops->[0x138]).",
  "evidence": "0x90f6e..0x90fa0; subB_imports.py: 0xd31e8=KeSetEvent, 0xd32f0=KeAcquireSpinLockRaiseToDpc, 0xd32e8=KeReleaseSpinLock; 0x7543c..0x754be; 0x7e91f..0x7e9e0; 0x8b260: imul eax,edx,0xff676980 (-10^7 * sec) -> KeWaitForSingleObject (0xd3300).",
  "confidence": "high"},
 {"claim": "В handler 0x90e80 НЕТ проверки алгоритма аутентификации (auth == WPA3_SAE/WPA3_PSK): разобранная структура (0x88 байт) не содержит полей auth/cipher и вообще не связана с контекстом соединения. Ограничение SAE находится на уровне connect/инициализации соединения: 0x77044 переводит WDI auth в внутреннее значение (WDI 8 WPA3_ENT_192 и 9 WPA3_SAE -> 4; 3 WPA и 6 RSNA -> 3; 10 OWE и 11 WPA3_ENT -> 8; 1,2,4,5,7 -> 0), в connect (0x75968) ветка internal auth==4 & cipher CCMP даёт лог 'WLAN_CIPHER_SUITE_CCMP with SAE (WPA3-Personal)' и принудительный cipher 0xfac08 (GCMP), а 0x756ec в RSN IE ставит AKM selector 8 (00-0f-ac-08) только при internal auth==4.",
  "evidence": "0x914a0: 0x916a2 call 0x7708c (cipher), 0x91687 call 0x77044 (auth, edx=[rax], rcx=rbx+0x38); 0x77044 sub-цепочка и mov [rcx],4/3/8; 0x75968: cmp [rbx+0x3c],0xfac04, test [rbx+0x38]&~0xc, cmp eax,4 -> 0x75bd7; 0x756ec: cmp [rbx+0x38],4 -> al=8. Строки 0x1400c5d40, 0x1400c5d20. subB_func_77044.txt, subB_func_756ec.txt, subB_func_75968.txt.",
  "confidence": "high"},
 {"claim": "Отдельной проверки 'auth == WPA3' перед выдачей SAE-параметров нет и в пути приёма auth-кадра: 0x58ba4 сравнивает алгоритм аутентификации кадра (802.11 auth algo == 3, т.е. SAE) с ожидаемым [state+0x14], но это классификация входящего кадра, а не допуск к OID. Признак SAE-поддержки в capabilities (SAEAuthenticationSupported / списки auth-cipher) в этом проходе не локализован: строка 'WPA3' в бинаре встречается только в логах cipher/SAE.",
  "evidence": "0x58ba4: 0x58c41 movzx r9d, word [rdx+0x14]; 0x58c5a cmp r15d,3; grep по xrefs_riprel.json: единственные строки с 'SAE'/'WPA3' - 28 штук (перечислены в отчёте), ни одной capability-строки; вывода 'SAE not supported' в бинаре нет.",
  "confidence": "medium"},
 {"claim": "0x58ba4 ('SAE peer confirmed') вызывается ровно из одной точки: 0x5ba96 внутри диспетчера приёма management-кадров 0x5b900, ветка (frame_control & 0xf0) == 0xb0 (подтип 11 = Authentication; до цели 0x10+0x20+0x20+0x30+0x20+0x10+0x10+0x10). Функция проверяет длину >= 0x1e, BSSID (frame+0x10..0x15) против state+0x58, ожидаемые alg/trans (state+0x14/+0x16), особый случай alg==3 (SAE: trans в (expected..2]), ненулевой status -> 'denied authentication (status %d)' + индикация; при alg==SAE && trans==2 && expected!=2 печатает '[INFO]%s: SAE peer confirmed', ставит state+0x28=1 и уходит в 0x7f85c; ветка 'expected==trans' идёт через проверку 0x56050 и тоже в 0x7f85c.",
  "evidence": "grep 'call.*0x140058ba4' по text_disasm.txt -> единственное совпадение 14005ba96; 0x5b963..0x5b9ab цепочка sub ecx / je; 0x58e1f..0x58e55; subB_func_58ba4.txt, subB_func_5b900.txt.",
  "confidence": "high"},
 {"claim": "0x8520c - конечный автомат SAE-транзакций: читает status (word [frame+0x1c]) и transaction (word [frame+0x1a]); status 0xd -> переходы 0x30/0x170; status 0 -> ожидаемые транзакции 1 (commit) и 2 (confirm); иначе -> 'SAE: Unexpected auth transaction number: %u' (0x1400c91f0); результаты (commit/confirm response) кладёт в adapter+0x7d6958/0x7d6960 и +0x7d6968/0x7d6970 + состояние +0x7d6974, затем вызывает 0x75098 (индикация в WDI). Вызывается из 0x7f85c при fc&0xfc==0xb0.",
  "evidence": "0x8527e..0x854ff; 0x7f8be cmp cx,0xb0; subB_func_8520c.txt, subB_func_7f85c.txt.",
  "confidence": "high"},
 {"claim": "Таблица имён TLV 0xa63xx-0xa65xx - это листья большого switch-резолвера 'WDI TLV type id -> имя' (функция 0xa54a0..0xa67ae, без пролога, возвращает указатель на строку). Диспетчер: jump table 0xdf2f8 для id 0x10e..0x16c (0x5f записей) плюс цепочки cmp для 0..0x10d/0xf7..0x101. SAE-идентификаторы: 0x14b INDICATION_TYPE, 0x14c STATUS, 0x14d COMMIT_RESPONSE, 0x14e CONFIRM_RESPONSE, 0x14f REQUEST_TYPE, 0x150 COMMIT_REQUEST, 0x151 CONFIRM_REQUEST, 0x152 FINITE_CYCLIC_GROUP, 0x153 SCALAR, 0x154 ELEMENT, 0x155 ANTI_CLOGGING_TOKEN, 0x156 SEND_CONFIRM, 0x157 CONFIRM. С парсингом/сериализацией WDI эта функция не связана: в .text нет ни одного call/lea/qword-указателя на 0xa54a0 (проверено сканированием всего файла на 4/8-байтовые ссылки). Реальный парсер SAE TLV - табличный: 0xa37e0 -> 0xa7234 -> 0xa67b0 (таблицы 0xdb7a8, 0xd9610, 0xd9650), освобождение - 0xa2e40.",
  "evidence": "subB_tlvtable_a63xx.txt (листья lea rax,[...];ret), subB_decode_tlvtable.py (таблица 0xdf2f8), subB_tlv_schema_0x87.txt; grep по text_disasm.txt и скан data на qword/dword 0xa54a0/0xa6230 -> 0 совпадений; subB_func_a67b0.txt.",
  "confidence": "high"},
 {"claim": "Побочная находка: WDI_TLV_SAE_INDICATION_TYPE/COMMIT_RESPONSE/CONFIRM_RESPONSE/STATUS/REQUEST_TYPE/COMMIT_REQUEST/CONFIRM_REQUEST имеют в этом драйвере id 0x14b..0x151, а SAE FINITE_CYCLIC_GROUP/SCALAR/ELEMENT/ANTI_CLOGGING_TOKEN/SEND_CONFIRM/CONFIRM - 0x152..0x157 (по jump table резолвера имён), что согласуется с порядком строк в .rdata.",
  "evidence": "0xdf2f8 + листья 0xa6407..0xa6530: 0x14b->0xdd660, 0x14c->0xdd6c0, 0x14d->0xdd680, 0x14e->0xdd6a0, 0x14f->0xdd6d8, 0x150->0xdd6f8, 0x151->0xdd718, 0x152->0xde588, 0x153->0xde5a8, 0x154->0xde5c0, 0x155->0xde5d8, 0x156->0xde5f8, 0x157->0xde618.",
  "confidence": "high"},
]

files = [
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_sae.json",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_handler_90e80.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_verify_raw.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_tlv_schema_0x87.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_tlvtable_a63xx.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_func_58ba4.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_func_5b900.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_func_8520c.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_func_7f85c.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_func_7e754.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_func_7543c_756ec.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_func_756ec.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_func_75968.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_func_77044.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_func_914a0.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_func_a7234.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_func_a67b0.txt",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_parse.py",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_imports.py",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_decode_tlvtable.py",
 "C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence/subB_dump_schema.py",
]

res = dict(findings=findings, comparisons=C, functions=functions, files=files)
with open(os.path.join(EV, 'subB_sae.json'), 'w', encoding='utf-8') as f:
    json.dump(res, f, ensure_ascii=False, indent=1)
print("comparisons", len(C), "functions", len(functions), "findings", len(findings))
