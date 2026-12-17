; S2 evidence: WDI GET_ADAPTER_CAPABILITIES handler (x64) in cabs/cab1/usbwifi_ndis650.sys
; sha256 b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4
; ImageBase 0x140000000; RVA = shown_VA - 0x140000000; file_off = RVA - 0xc00 (.text)
; Command: llvm-objdump -d --arch-name=x86-64 --x86-asm-syntax=intel --adjust-vma=0x140000000 --start-address=<VA> --stop-address=<VA>
;
; ===== FUNCTION 1: GenerateWdiGetAdapterCapabilities =====
; RVA 0x8e100..0x8e2ba (size 0x1ba), file offset 0x8d500..0x8d6ba
; pdata unwind RVA 0x000e371c (functions.tsv row 0x8e100 0x8e2ba)
; OID dispatch entry name OID_WDI_GET_ADAPTER_CAPABILITIES at file 0xfb8b8 / RVA 0xfd2b8,
;   handler qword 0x14008e100 stored at file 0xfb928 / RVA 0xfd328 (name_fo+0x70).
; Calls: 0x8d6a8 (fills 0x348 aggregate at rsp+0x40), 0xa2fc8 (serializes aggregate to TLVs).
0000000140001000 <.text>:
14008e100: 48 89 5c 24 18              	mov	qword ptr [rsp + 0x18], rbx
14008e105: 55                          	push	rbp
14008e106: 56                          	push	rsi
14008e107: 57                          	push	rdi
14008e108: 48 8d ac 24 60 fd ff ff     	lea	rbp, [rsp - 0x2a0]
14008e110: 48 81 ec a0 03 00 00        	sub	rsp, 0x3a0
14008e117: 48 8b 05 b2 fd 06 00        	mov	rax, qword ptr [rip + 0x6fdb2] # 0x1400fded0
14008e11e: 48 33 c4                    	xor	rax, rsp
14008e121: 48 89 85 90 02 00 00        	mov	qword ptr [rbp + 0x290], rax
14008e128: 48 8b fa                    	mov	rdi, rdx
14008e12b: 48 8b d9                    	mov	rbx, rcx
14008e12e: 33 d2                       	xor	edx, edx
14008e130: 48 8d 4c 24 40              	lea	rcx, [rsp + 0x40]
14008e135: 41 b8 48 03 00 00           	mov	r8d, 0x348
14008e13b: e8 80 9f 01 00              	call	0x1400a80c0 <.text+0xa70c0>
14008e140: 48 83 64 24 38 00           	and	qword ptr [rsp + 0x38], 0x0
14008e146: 83 64 24 30 00              	and	dword ptr [rsp + 0x30], 0x0
14008e14b: f6 05 fe de 06 00 08        	test	byte ptr [rip + 0x6defe], 0x8 # 0x1400fc050
14008e152: 48 8b 07                    	mov	rax, qword ptr [rdi]
14008e155: 48 8b 70 28                 	mov	rsi, qword ptr [rax + 0x28]
14008e159: 74 23                       	je	0x14008e17e <.text+0x8d17e>
14008e15b: 83 3d e6 de 06 00 04        	cmp	dword ptr [rip + 0x6dee6], 0x4 # 0x1400fc048
14008e162: 72 1a                       	jb	0x14008e17e <.text+0x8d17e>
14008e164: 4c 8d 05 e5 fe 03 00        	lea	r8, [rip + 0x3fee5]     # 0x1400ce050 <.text+0xcd050>
14008e16b: 48 8d 15 de a8 01 00        	lea	rdx, [rip + 0x1a8de]    # 0x1400a8a50 <.text+0xa7a50>
14008e172: 48 8d 0d 77 86 03 00        	lea	rcx, [rip + 0x38677]    # 0x1400c67f0 <.text+0xc57f0>
14008e179: e8 f3 98 01 00              	call	0x1400a7a71 <.text+0xa6a71>
14008e17e: 48 8d 54 24 40              	lea	rdx, [rsp + 0x40]
14008e183: 48 8b cb                    	mov	rcx, rbx
14008e186: e8 1d f5 ff ff              	call	0x14008d6a8 <.text+0x8c6a8>
14008e18b: 4c 8b 43 08                 	mov	r8, qword ptr [rbx + 0x8]
14008e18f: 48 8d 44 24 38              	lea	rax, [rsp + 0x38]
14008e194: 49 81 c0 20 12 00 00        	add	r8, 0x1220
14008e19b: 48 89 44 24 20              	mov	qword ptr [rsp + 0x20], rax
14008e1a0: 4c 8d 4c 24 30              	lea	r9, [rsp + 0x30]
14008e1a5: 33 d2                       	xor	edx, edx
14008e1a7: 48 8d 4c 24 40              	lea	rcx, [rsp + 0x40]
14008e1ac: e8 17 4e 01 00              	call	0x1400a2fc8 <.text+0xa1fc8>
14008e1b1: 8b d8                       	mov	ebx, eax
14008e1b3: 85 c0                       	test	eax, eax
14008e1b5: 74 35                       	je	0x14008e1ec <.text+0x8d1ec>
14008e1b7: f6 05 92 de 06 00 02        	test	byte ptr [rip + 0x6de92], 0x2 # 0x1400fc050
14008e1be: 0f 84 d2 00 00 00           	je	0x14008e296 <.text+0x8d296>
14008e1c4: 83 3d 7d de 06 00 03        	cmp	dword ptr [rip + 0x6de7d], 0x3 # 0x1400fc048
14008e1cb: 0f 82 c5 00 00 00           	jb	0x14008e296 <.text+0x8d296>
14008e1d1: 44 8b c0                    	mov	r8d, eax
14008e1d4: 48 8d 15 75 a8 01 00        	lea	rdx, [rip + 0x1a875]    # 0x1400a8a50 <.text+0xa7a50>
14008e1db: 48 8d 0d 9e fe 03 00        	lea	rcx, [rip + 0x3fe9e]    # 0x1400ce080 <.text+0xcd080>
14008e1e2: e8 8a 98 01 00              	call	0x1400a7a71 <.text+0xa6a71>
14008e1e7: e9 aa 00 00 00              	jmp	0x14008e296 <.text+0x8d296>
14008e1ec: 48 8b 17                    	mov	rdx, qword ptr [rdi]
14008e1ef: 44 8b 44 24 30              	mov	r8d, dword ptr [rsp + 0x30]
14008e1f4: 8b 4a 34                    	mov	ecx, dword ptr [rdx + 0x34]
14008e1f7: 49 8d 40 10                 	lea	rax, [r8 + 0x10]
14008e1fb: 48 3b c8                    	cmp	rcx, rax
14008e1fe: 72 1e                       	jb	0x14008e21e <.text+0x8d21e>
14008e200: 48 8b 4a 28                 	mov	rcx, qword ptr [rdx + 0x28]
14008e204: 48 8b 54 24 38              	mov	rdx, qword ptr [rsp + 0x38]
14008e209: 48 83 c1 10                 	add	rcx, 0x10
14008e20d: e8 2a bf ff ff              	call	0x14008a13c <.text+0x8913c>
14008e212: 48 8b 0f                    	mov	rcx, qword ptr [rdi]
14008e215: 8b 44 24 30                 	mov	eax, dword ptr [rsp + 0x30]
14008e219: 01 41 3c                    	add	dword ptr [rcx + 0x3c], eax
14008e21c: eb 34                       	jmp	0x14008e252 <.text+0x8d252>
14008e21e: 41 8d 40 10                 	lea	eax, [r8 + 0x10]
14008e222: bb 16 00 01 c0              	mov	ebx, 0xc0010016
14008e227: 01 42 44                    	add	dword ptr [rdx + 0x44], eax
14008e22a: f6 05 1f de 06 00 02        	test	byte ptr [rip + 0x6de1f], 0x2 # 0x1400fc050
14008e231: 74 1f                       	je	0x14008e252 <.text+0x8d252>
14008e233: 83 3d 0e de 06 00 03        	cmp	dword ptr [rip + 0x6de0e], 0x3 # 0x1400fc048
14008e23a: 72 16                       	jb	0x14008e252 <.text+0x8d252>
14008e23c: 44 8b c3                    	mov	r8d, ebx
14008e23f: 48 8d 15 0a a8 01 00        	lea	rdx, [rip + 0x1a80a]    # 0x1400a8a50 <.text+0xa7a50>
14008e246: 48 8d 0d 93 fe 03 00        	lea	rcx, [rip + 0x3fe93]    # 0x1400ce0e0 <.text+0xcd0e0>
14008e24d: e8 1f 98 01 00              	call	0x1400a7a71 <.text+0xa6a71>
14008e252: 48 8b 4c 24 38              	mov	rcx, qword ptr [rsp + 0x38]
14008e257: 48 85 c9                    	test	rcx, rcx
14008e25a: 74 0b                       	je	0x14008e267 <.text+0x8d267>
14008e25c: e8 8f 95 01 00              	call	0x1400a77f0 <.text+0xa67f0>
14008e261: 48 83 64 24 38 00           	and	qword ptr [rsp + 0x38], 0x0
14008e267: 89 5e 04                    	mov	dword ptr [rsi + 0x4], ebx
14008e26a: f6 05 df dd 06 00 08        	test	byte ptr [rip + 0x6dddf], 0x8 # 0x1400fc050
14008e271: 74 23                       	je	0x14008e296 <.text+0x8d296>
14008e273: 83 3d ce dd 06 00 04        	cmp	dword ptr [rip + 0x6ddce], 0x4 # 0x1400fc048
14008e27a: 72 1a                       	jb	0x14008e296 <.text+0x8d296>
14008e27c: 4c 8d 05 cd fd 03 00        	lea	r8, [rip + 0x3fdcd]     # 0x1400ce050 <.text+0xcd050>
14008e283: 48 8d 15 c6 a7 01 00        	lea	rdx, [rip + 0x1a7c6]    # 0x1400a8a50 <.text+0xa7a50>
14008e28a: 48 8d 0d 4f 66 03 00        	lea	rcx, [rip + 0x3664f]    # 0x1400c48e0 <.text+0xc38e0>
14008e291: e8 db 97 01 00              	call	0x1400a7a71 <.text+0xa6a71>
14008e296: 8b c3                       	mov	eax, ebx
14008e298: 48 8b 8d 90 02 00 00        	mov	rcx, qword ptr [rbp + 0x290]
14008e29f: 48 33 cc                    	xor	rcx, rsp
14008e2a2: e8 f9 97 01 00              	call	0x1400a7aa0 <.text+0xa6aa0>
14008e2a7: 48 8b 9c 24 d0 03 00 00     	mov	rbx, qword ptr [rsp + 0x3d0]
14008e2af: 48 81 c4 a0 03 00 00        	add	rsp, 0x3a0
14008e2b6: 5f                          	pop	rdi
14008e2b7: 5e                          	pop	rsi
14008e2b8: 5d                          	pop	rbp
14008e2b9: c3                          	ret

; ===== FUNCTION 2: fill capabilities aggregate (called from 0x8e186) =====
; RVA 0x8d6a8..0x8db96 (size 0x4ee), file offset 0x8caa8..0x8cf96
; pdata unwind RVA 0x000e365c (functions.tsv row 0x8d6a8 0x8db96)
; Writes counts/pointers for WDI_TLV_UNICAST_ALGORITHM_LIST (0x13), WDI_TLV_MULTICAST_DATA_ALGORITHM_LIST (0x14),
; WDI_TLV_MULTICAST_MGMT_ALGORITHM_LIST (0x15) at aggregate+0xc0/0xc8, +0xd8/0xe0, +0xf0/0xf8.
; Key instructions: 0x8d714 mov r12d,1; 0x8d75a lea r8d,[r12+0x15] (=22); 0x8d789 lea r11d,[r12+2] (=3);
;   0x8d766 lea rcx,[rip+0x6e923] -> 0x1400fc090; 0x8d772 lea rdx,[rip+0x6e9c7] -> 0x1400fc140;
;   0x8d7ad lea rax,[rip+0x6ea3c] -> 0x1400fc1f0; stores at 0x8d832/0x8d839, 0x8d840/0x8d7c8, 0x8d847/0x8d7cf.
0000000140001000 <.text>:
14008d6a8: 48 8b c4                    	mov	rax, rsp
14008d6ab: 48 89 58 08                 	mov	qword ptr [rax + 0x8], rbx
14008d6af: 48 89 68 10                 	mov	qword ptr [rax + 0x10], rbp
14008d6b3: 48 89 78 18                 	mov	qword ptr [rax + 0x18], rdi
14008d6b7: 4c 89 60 20                 	mov	qword ptr [rax + 0x20], r12
14008d6bb: 41 55                       	push	r13
14008d6bd: 41 56                       	push	r14
14008d6bf: 41 57                       	push	r15
14008d6c1: 48 83 ec 20                 	sub	rsp, 0x20
14008d6c5: 48 0f ba 25 82 e9 06 00 22  	bt	qword ptr [rip + 0x6e982], 0x22 # 0x1400fc050
14008d6ce: 48 8b da                    	mov	rbx, rdx
14008d6d1: 48 8b f9                    	mov	rdi, rcx
14008d6d4: 41 bf 04 00 00 00           	mov	r15d, 0x4
14008d6da: 73 23                       	jae	0x14008d6ff <.text+0x8c6ff>
14008d6dc: 44 39 3d 65 e9 06 00        	cmp	dword ptr [rip + 0x6e965], r15d # 0x1400fc048
14008d6e3: 72 1a                       	jb	0x14008d6ff <.text+0x8c6ff>
14008d6e5: 4c 8d 05 c4 f6 03 00        	lea	r8, [rip + 0x3f6c4]     # 0x1400ccdb0 <.text+0xcbdb0>
14008d6ec: 48 8d 15 5d b3 01 00        	lea	rdx, [rip + 0x1b35d]    # 0x1400a8a50 <.text+0xa7a50>
14008d6f3: 48 8d 0d f6 90 03 00        	lea	rcx, [rip + 0x390f6]    # 0x1400c67f0 <.text+0xc57f0>
14008d6fa: e8 72 a3 01 00              	call	0x1400a7a71 <.text+0xa6a71>
14008d6ff: 48 8b cf                    	mov	rcx, rdi
14008d702: e8 3d 98 ff ff              	call	0x140086f44 <.text+0x85f44>
14008d707: ba 48 03 00 00              	mov	edx, 0x348
14008d70c: 48 8b cb                    	mov	rcx, rbx
14008d70f: e8 58 d7 ff ff              	call	0x14008ae6c <.text+0x89e6c>
14008d714: 41 bc 01 00 00 00           	mov	r12d, 0x1
14008d71a: c7 43 08 00 08 00 00        	mov	dword ptr [rbx + 0x8], 0x800
14008d721: 44 09 23                    	or	dword ptr [rbx], r12d
14008d724: 48 8d 97 68 88 04 00        	lea	rdx, [rdi + 0x48868]
14008d72b: 44 09 63 04                 	or	dword ptr [rbx + 0x4], r12d
14008d72f: 48 8d 4b 1e                 	lea	rcx, [rbx + 0x1e]
14008d733: c7 43 14 dc 05 00 00        	mov	dword ptr [rbx + 0x14], 0x5dc
14008d73a: 41 8d 6c 24 1f              	lea	ebp, [r12 + 0x1f]
14008d73f: 8d 45 e8                    	lea	eax, [rbp - 0x18]
14008d742: 89 6b 18                    	mov	dword ptr [rbx + 0x18], ebp
14008d745: 45 8d 44 24 05              	lea	r8d, [r12 + 0x5]
14008d74a: 66 89 43 1c                 	mov	word ptr [rbx + 0x1c], ax
14008d74e: e8 e9 c9 ff ff              	call	0x14008a13c <.text+0x8913c>
14008d753: c7 43 2c 01 01 01 01        	mov	dword ptr [rbx + 0x2c], 0x1010101
14008d75a: 45 8d 44 24 15              	lea	r8d, [r12 + 0x15]
14008d75f: c7 43 30 01 01 01 01        	mov	dword ptr [rbx + 0x30], 0x1010101
14008d766: 48 8d 0d 23 e9 06 00        	lea	rcx, [rip + 0x6e923]    # 0x1400fc090
14008d76d: 66 44 89 63 44              	mov	word ptr [rbx + 0x44], r12w
14008d772: 48 8d 15 c7 e9 06 00        	lea	rdx, [rip + 0x6e9c7]    # 0x1400fc140
14008d779: 44 88 63 4a                 	mov	byte ptr [rbx + 0x4a], r12b
14008d77d: 45 8d 4c 24 0c              	lea	r9d, [r12 + 0xc]
14008d782: c7 43 50 06 00 00 00        	mov	dword ptr [rbx + 0x50], 0x6
14008d789: 45 8d 5c 24 02              	lea	r11d, [r12 + 0x2]
14008d78e: 45 33 f6                    	xor	r14d, r14d
14008d791: b8 f0 d2 00 00              	mov	eax, 0xd2f0
14008d796: 89 43 24                    	mov	dword ptr [rbx + 0x24], eax
14008d799: 41 ba ff 00 00 00           	mov	r10d, 0xff
14008d79f: 89 43 28                    	mov	dword ptr [rbx + 0x28], eax
14008d7a2: 48 8d 05 fb ea 06 00        	lea	rax, [rip + 0x6eafb]    # 0x1400fc2a4
14008d7a9: 48 89 43 58                 	mov	qword ptr [rbx + 0x58], rax
14008d7ad: 48 8d 05 3c ea 06 00        	lea	rax, [rip + 0x6ea3c]    # 0x1400fc1f0
14008d7b4: 66 44 89 73 34              	mov	word ptr [rbx + 0x34], r14w
14008d7b9: 44 89 73 40                 	mov	dword ptr [rbx + 0x40], r14d
14008d7bd: 44 88 73 47                 	mov	byte ptr [rbx + 0x47], r14b
14008d7c1: 83 8b 80 00 00 00 07        	or	dword ptr [rbx + 0x80], 0x7
14008d7c8: 48 89 93 e0 00 00 00        	mov	qword ptr [rbx + 0xe0], rdx
14008d7cf: 48 89 83 f8 00 00 00        	mov	qword ptr [rbx + 0xf8], rax
14008d7d6: 44 89 93 84 00 00 00        	mov	dword ptr [rbx + 0x84], r10d
14008d7dd: c7 83 88 00 00 00 08 00 00 00       	mov	dword ptr [rbx + 0x88], 0x8
14008d7e7: 44 89 a3 8c 00 00 00        	mov	dword ptr [rbx + 0x8c], r12d
14008d7ee: 89 ab 90 00 00 00           	mov	dword ptr [rbx + 0x90], ebp
14008d7f4: 89 ab 94 00 00 00           	mov	dword ptr [rbx + 0x94], ebp
14008d7fa: 44 89 bb 98 00 00 00        	mov	dword ptr [rbx + 0x98], r15d
14008d801: 44 89 8b 9c 00 00 00        	mov	dword ptr [rbx + 0x9c], r9d
14008d808: 89 ab a0 00 00 00           	mov	dword ptr [rbx + 0xa0], ebp
14008d80e: c7 83 a4 00 00 00 00 01 01 00       	mov	dword ptr [rbx + 0xa4], 0x10100
14008d818: 66 44 89 b3 a8 00 00 00     	mov	word ptr [rbx + 0xa8], r14w
14008d820: c7 83 ac 00 00 00 0a 00 00 00       	mov	dword ptr [rbx + 0xac], 0xa
14008d82a: 66 44 89 b3 b0 00 00 00     	mov	word ptr [rbx + 0xb0], r14w
14008d832: 44 89 83 c0 00 00 00        	mov	dword ptr [rbx + 0xc0], r8d
14008d839: 48 89 8b c8 00 00 00        	mov	qword ptr [rbx + 0xc8], rcx
14008d840: 44 89 83 d8 00 00 00        	mov	dword ptr [rbx + 0xd8], r8d
14008d847: 44 89 9b f0 00 00 00        	mov	dword ptr [rbx + 0xf0], r11d
14008d84e: 83 0b 02                    	or	dword ptr [rbx], 0x2
14008d851: 48 89 93 48 01 00 00        	mov	qword ptr [rbx + 0x148], rdx
14008d858: 48 8d 97 6e 88 04 00        	lea	rdx, [rdi + 0x4886e]
14008d85f: 44 89 bb 08 01 00 00        	mov	dword ptr [rbx + 0x108], r15d
14008d866: 44 89 a3 0c 01 00 00        	mov	dword ptr [rbx + 0x10c], r12d
14008d86d: 89 ab 10 01 00 00           	mov	dword ptr [rbx + 0x110], ebp
14008d873: c7 83 14 01 00 00 80 00 00 00       	mov	dword ptr [rbx + 0x114], 0x80
14008d87d: 44 89 bb 18 01 00 00        	mov	dword ptr [rbx + 0x118], r15d
14008d884: 44 89 bb 1c 01 00 00        	mov	dword ptr [rbx + 0x11c], r15d
14008d88b: 44 89 8b 20 01 00 00        	mov	dword ptr [rbx + 0x120], r9d
14008d892: 44 88 b3 24 01 00 00        	mov	byte ptr [rbx + 0x124], r14b
14008d899: 44 89 83 28 01 00 00        	mov	dword ptr [rbx + 0x128], r8d
14008d8a0: 48 89 8b 30 01 00 00        	mov	qword ptr [rbx + 0x130], rcx
14008d8a7: 44 88 b3 38 01 00 00        	mov	byte ptr [rbx + 0x138], r14b
14008d8ae: 44 89 83 40 01 00 00        	mov	dword ptr [rbx + 0x140], r8d
14008d8b5: 44 88 b3 50 01 00 00        	mov	byte ptr [rbx + 0x150], r14b
14008d8bc: 44 09 3b                    	or	dword ptr [rbx], r15d
14008d8bf: c7 83 58 01 00 00 01 01 01 01       	mov	dword ptr [rbx + 0x158], 0x1010101
14008d8c9: 66 c7 83 5c 01 00 00 01 01  	mov	word ptr [rbx + 0x15c], 0x101
14008d8d2: 83 0b 08                    	or	dword ptr [rbx], 0x8
14008d8d5: 8a 0a                       	mov	cl, byte ptr [rdx]
14008d8d7: 88 8b 78 01 00 00           	mov	byte ptr [rbx + 0x178], cl
14008d8dd: 8a 87 6f 88 04 00           	mov	al, byte ptr [rdi + 0x4886f]
14008d8e3: 88 83 79 01 00 00           	mov	byte ptr [rbx + 0x179], al
14008d8e9: 80 c9 02                    	or	cl, 0x2
14008d8ec: 8a 87 70 88 04 00           	mov	al, byte ptr [rdi + 0x48870]
14008d8f2: 88 83 7a 01 00 00           	mov	byte ptr [rbx + 0x17a], al
14008d8f8: 8a 87 71 88 04 00           	mov	al, byte ptr [rdi + 0x48871]
14008d8fe: 88 83 7b 01 00 00           	mov	byte ptr [rbx + 0x17b], al
14008d904: 8a 87 72 88 04 00           	mov	al, byte ptr [rdi + 0x48872]
14008d90a: 88 83 7c 01 00 00           	mov	byte ptr [rbx + 0x17c], al
14008d910: 8a 87 73 88 04 00           	mov	al, byte ptr [rdi + 0x48873]
14008d916: 88 8b 78 01 00 00           	mov	byte ptr [rbx + 0x178], cl
14008d91c: 48 8b cb                    	mov	rcx, rbx
14008d91f: 48 89 93 a0 01 00 00        	mov	qword ptr [rbx + 0x1a0], rdx
14008d926: 48 8b d7                    	mov	rdx, rdi
14008d929: 88 83 7d 01 00 00           	mov	byte ptr [rbx + 0x17d], al
14008d92f: 66 c7 83 60 01 00 00 01 01  	mov	word ptr [rbx + 0x160], 0x101
14008d938: 44 89 9b 64 01 00 00        	mov	dword ptr [rbx + 0x164], r11d
14008d93f: 66 c7 83 68 01 00 00 01 01  	mov	word ptr [rbx + 0x168], 0x101
14008d948: c7 83 6c 01 00 00 f4 01 00 00       	mov	dword ptr [rbx + 0x16c], 0x1f4
14008d952: 44 88 a3 6a 01 00 00        	mov	byte ptr [rbx + 0x16a], r12b
14008d959: c7 83 70 01 00 00 88 13 00 00       	mov	dword ptr [rbx + 0x170], 0x1388
14008d963: c7 83 74 01 00 00 00 00 00 08       	mov	dword ptr [rbx + 0x174], 0x8000000
14008d96d: c7 83 80 01 00 00 02 00 00 00       	mov	dword ptr [rbx + 0x180], 0x2
14008d977: c6 83 84 01 00 00 02        	mov	byte ptr [rbx + 0x184], 0x2
14008d97e: 44 89 93 88 01 00 00        	mov	dword ptr [rbx + 0x188], r10d
14008d985: 66 44 89 b3 8c 01 00 00     	mov	word ptr [rbx + 0x18c], r14w
14008d98d: 44 88 b3 8e 01 00 00        	mov	byte ptr [rbx + 0x18e], r14b
14008d994: 44 89 a3 98 01 00 00        	mov	dword ptr [rbx + 0x198], r12d
14008d99b: 83 0b 10                    	or	dword ptr [rbx], 0x10
14008d99e: 44 09 a3 b0 01 00 00        	or	dword ptr [rbx + 0x1b0], r12d
14008d9a5: 44 89 a3 b4 01 00 00        	mov	dword ptr [rbx + 0x1b4], r12d
14008d9ac: c7 83 b8 01 00 00 ff 01 ff 00       	mov	dword ptr [rbx + 0x1b8], 0xff01ff
14008d9b6: 44 88 a3 bc 01 00 00        	mov	byte ptr [rbx + 0x1bc], r12b
14008d9bd: c7 83 be 01 00 00 00 00 01 00       	mov	dword ptr [rbx + 0x1be], 0x10000
14008d9c7: 44 88 b3 c2 01 00 00        	mov	byte ptr [rbx + 0x1c2], r14b
14008d9ce: c7 83 c4 01 00 00 2c 01 00 00       	mov	dword ptr [rbx + 0x1c4], 0x12c
14008d9d8: 09 2b                       	or	dword ptr [rbx], ebp
14008d9da: e8 81 fa ff ff              	call	0x14008d460 <.text+0x8c460>
14008d9df: 83 0b 40                    	or	dword ptr [rbx], 0x40
14008d9e2: 45 8b de                    	mov	r11d, r14d
14008d9e5: 48 8b 17                    	mov	rdx, qword ptr [rdi]
14008d9e8: 8b 0b                       	mov	ecx, dword ptr [rbx]
14008d9ea: 48 8b 82 40 08 00 00        	mov	rax, qword ptr [rdx + 0x840]
14008d9f1: 44 8b 00                    	mov	r8d, dword ptr [rax]
14008d9f4: 45 85 c0                    	test	r8d, r8d
14008d9f7: 0f 84 21 01 00 00           	je	0x14008db1e <.text+0x8cb1e>
14008d9fd: 48 8d ba 6c 08 00 00        	lea	rdi, [rdx + 0x86c]
14008da04: 48 8b 82 50 08 00 00        	mov	rax, qword ptr [rdx + 0x850]
14008da0b: 45 8b c3                    	mov	r8d, r11d
14008da0e: 49 69 c8 28 04 00 00        	imul	rcx, r8, 0x428
14008da15: 4f 8d 14 c0                 	lea	r10, [r8 + 8*r8]
14008da19: 44 8b 0c 01                 	mov	r9d, dword ptr [rcx + rax]
14008da1d: 46 89 8c d2 50 0b 00 00     	mov	dword ptr [rdx + 8*r10 + 0xb50], r9d
14008da25: 46 88 b4 d2 54 0b 00 00     	mov	byte ptr [rdx + 8*r10 + 0xb54], r14b
14008da2d: 4a c7 84 d2 58 0b 00 00 dc 05 00 00 	mov	qword ptr [rdx + 8*r10 + 0xb58], 0x5dc
14008da39: 42 c7 84 d2 60 0b 00 00 03 00 00 00 	mov	dword ptr [rdx + 8*r10 + 0xb60], 0x3
14008da45: 8b 82 68 08 00 00           	mov	eax, dword ptr [rdx + 0x868]
14008da4b: 42 89 84 d2 68 0b 00 00     	mov	dword ptr [rdx + 8*r10 + 0xb68], eax
14008da53: 4a 89 bc d2 70 0b 00 00     	mov	qword ptr [rdx + 8*r10 + 0xb70], rdi
14008da5b: 45 2b cf                    	sub	r9d, r15d
14008da5e: 0f 84 83 00 00 00           	je	0x14008dae7 <.text+0x8cae7>
14008da64: 45 2b cc                    	sub	r9d, r12d
14008da67: 74 6d                       	je	0x14008dad6 <.text+0x8cad6>
14008da69: 45 2b cc                    	sub	r9d, r12d
14008da6c: 74 53                       	je	0x14008dac1 <.text+0x8cac1>
14008da6e: 45 2b cc                    	sub	r9d, r12d
14008da71: 74 39                       	je	0x14008daac <.text+0x8caac>
14008da73: 45 2b cc                    	sub	r9d, r12d
14008da76: 74 1f                       	je	0x14008da97 <.text+0x8ca97>
14008da78: 41 83 f9 02                 	cmp	r9d, 0x2
14008da7c: 0f 85 84 00 00 00           	jne	0x14008db06 <.text+0x8cb06>
14008da82: 42 c7 84 d2 80 0b 00 00 0c 00 00 00 	mov	dword ptr [rdx + 8*r10 + 0xb80], 0xc
14008da8e: 48 8d 0d 93 e8 06 00        	lea	rcx, [rip + 0x6e893]    # 0x1400fc328
14008da95: eb 63                       	jmp	0x14008dafa <.text+0x8cafa>
14008da97: 42 c7 84 d2 80 0b 00 00 1e 00 00 00 	mov	dword ptr [rdx + 8*r10 + 0xb80], 0x1e
14008daa3: 48 8d 0d 06 e8 06 00        	lea	rcx, [rip + 0x6e806]    # 0x1400fc2b0
14008daaa: eb 4e                       	jmp	0x14008dafa <.text+0x8cafa>
14008daac: 42 c7 84 d2 80 0b 00 00 0f 00 00 00 	mov	dword ptr [rdx + 8*r10 + 0xb80], 0xf
14008dab8: 48 8d 0d a9 e7 06 00        	lea	rcx, [rip + 0x6e7a9]    # 0x1400fc268
14008dabf: eb 39                       	jmp	0x14008dafa <.text+0x8cafa>
14008dac1: 42 c7 84 d2 80 0b 00 00 0c 00 00 00 	mov	dword ptr [rdx + 8*r10 + 0xb80], 0xc
14008dacd: 48 8d 0d 44 e7 06 00        	lea	rcx, [rip + 0x6e744]    # 0x1400fc218
14008dad4: eb 24                       	jmp	0x14008dafa <.text+0x8cafa>
14008dad6: 46 89 bc d2 80 0b 00 00     	mov	dword ptr [rdx + 8*r10 + 0xb80], r15d
14008dade: 48 8d 0d 23 e7 06 00        	lea	rcx, [rip + 0x6e723]    # 0x1400fc208
14008dae5: eb 13                       	jmp	0x14008dafa <.text+0x8cafa>
14008dae7: 42 c7 84 d2 80 0b 00 00 08 00 00 00 	mov	dword ptr [rdx + 8*r10 + 0xb80], 0x8
14008daf3: 48 8d 0d 4e e7 06 00        	lea	rcx, [rip + 0x6e74e]    # 0x1400fc248
14008dafa: 4b 8d 04 c0                 	lea	rax, [r8 + 8*r8]
14008dafe: 48 89 8c c2 88 0b 00 00     	mov	qword ptr [rdx + 8*rax + 0xb88], rcx
14008db06: 48 8b 82 40 08 00 00        	mov	rax, qword ptr [rdx + 0x840]
14008db0d: 45 03 dc                    	add	r11d, r12d
14008db10: 44 8b 00                    	mov	r8d, dword ptr [rax]
14008db13: 45 3b d8                    	cmp	r11d, r8d
14008db16: 0f 82 e8 fe ff ff           	jb	0x14008da04 <.text+0x8ca04>
14008db1c: 8b 0b                       	mov	ecx, dword ptr [rbx]
14008db1e: 0f ba e9 07                 	bts	ecx, 0x7
14008db22: 44 89 83 e0 01 00 00        	mov	dword ptr [rbx + 0x1e0], r8d
14008db29: 48 8d 82 50 0b 00 00        	lea	rax, [rdx + 0xb50]
14008db30: 89 0b                       	mov	dword ptr [rbx], ecx
14008db32: 48 89 83 e8 01 00 00        	mov	qword ptr [rbx + 0x1e8], rax
14008db39: 4c 89 b3 1c 02 00 00        	mov	qword ptr [rbx + 0x21c], r14
14008db40: 44 89 b3 24 02 00 00        	mov	dword ptr [rbx + 0x224], r14d
14008db47: 48 0f ba 25 00 e5 06 00 22  	bt	qword ptr [rip + 0x6e500], 0x22 # 0x1400fc050
14008db50: 73 23                       	jae	0x14008db75 <.text+0x8cb75>
14008db52: 44 39 3d ef e4 06 00        	cmp	dword ptr [rip + 0x6e4ef], r15d # 0x1400fc048
14008db59: 72 1a                       	jb	0x14008db75 <.text+0x8cb75>
14008db5b: 4c 8d 05 4e f2 03 00        	lea	r8, [rip + 0x3f24e]     # 0x1400ccdb0 <.text+0xcbdb0>
14008db62: 48 8d 15 e7 ae 01 00        	lea	rdx, [rip + 0x1aee7]    # 0x1400a8a50 <.text+0xa7a50>
14008db69: 48 8d 0d 70 6d 03 00        	lea	rcx, [rip + 0x36d70]    # 0x1400c48e0 <.text+0xc38e0>
14008db70: e8 fc 9e 01 00              	call	0x1400a7a71 <.text+0xa6a71>
14008db75: 48 8b 5c 24 40              	mov	rbx, qword ptr [rsp + 0x40]
14008db7a: 33 c0                       	xor	eax, eax
14008db7c: 48 8b 6c 24 48              	mov	rbp, qword ptr [rsp + 0x48]
14008db81: 48 8b 7c 24 50              	mov	rdi, qword ptr [rsp + 0x50]
14008db86: 4c 8b 64 24 58              	mov	r12, qword ptr [rsp + 0x58]
14008db8b: 48 83 c4 20                 	add	rsp, 0x20
14008db8f: 41 5f                       	pop	r15
14008db91: 41 5e                       	pop	r14
14008db93: 41 5d                       	pop	r13
14008db95: c3                          	ret
