; ---------------------------------------------------------------------------
; tlv_name_lookup.asm
; Target:    cabs/cab1/usbwifi_ndis650.sys
;            sha256 b2c49fb30abe84a59a0f8d04fab17d296a7ab7fce155870e5939872c210034f4
;            ImageBase 0x140000000
;
; Function:  TLV type-id (uint32 in ECX) -> TLV name string (char* in RAX)
; begin_rva        = 0x000a54a0   (VA 0x1400a54a0)
; end_rva          = 0x000a67b0   (VA 0x1400a67b0, exclusive; last insn 0x1400a67ac ret)
; size             = 0x1310 bytes
; unwind_rva       = none  -- LEAF FUNCTION, no RUNTIME_FUNCTION entry in .pdata
;
; NOTE ON .pdata COVERAGE
;   Addresses 0xa55be..0xa5ee9 (the cmp/sub switch chain cited in the task) are
;   NOT covered by any .pdata RUNTIME_FUNCTION entry. The .pdata-covered
;   neighbours are:
;     prev entry: 0x000a4e68 .. 0x000a53c3  (unwind 0x000e3ec8)
;     next entry: 0x000a67b0 .. 0x000a6aae  (unwind 0x000e3e44)
;   The gap 0xa53c4..0xa67af contains two things:
;     0xa53c4..0xa549e  a .pdata-covered function (entry 2181)
;     0xa54a0..0xa67b0  THIS leaf function, identified by int3 padding before it
;                       (0xa549d..0xa549f = cc cc cc) and after its last ret
;                       (0xa67ad..0xa67af = cc cc cc).
;   Function boundaries were derived from code layout, not from .pdata.
;
; SWITCH STRUCTURE (two dispatch mechanisms)
;   1) cmp/sub binary-search chain over ECX for ids 0x000..0x10d, 0x16d..0x1xx,
;      and 0xffe1..0xfff8 (WDI_TLV_TEST1..TEST24).
;   2) relative jump table for ids 0x10e..0x16c:
;        add  ecx, 0xfffffef2        ; ecx -= 0x10e
;        cmp  ecx, 0x5e / ja default ; 0x5f entries
;        mov  ecx, [rdx + 4*rcx + 0xdf2f8]   ; table at RVA 0xdf2f8 (.rdata)
;        add  rcx, rdx / jmp rcx             ; image-relative targets
;   Default (unmapped ids) returns the string "UNKNOWN_TLV" (RVA 0xded70).
;   Complete map: evidence/tlv_id_name_map.tsv (338 real ids, 0x1..0xfff8).
;
; Disassembler: llvm-objdump --arch-name=x86-64 --x86-asm-syntax=intel
;               --adjust-vma=0x140000000 --start-address=0x1400a54a0
;               --stop-address=0x1400a67b0
; ---------------------------------------------------------------------------


cabs/cab1/usbwifi_ndis650.sys:	file format coff-x86-64

Disassembly of section .text:

0000000140001000 <.text>:
1400a54a0: b8 e1 ff 00 00              	mov	eax, 0xffe1
1400a54a5: 3b c8                       	cmp	ecx, eax
1400a54a7: 0f 87 88 11 00 00           	ja	0x1400a6635 <.text+0xa5635>
1400a54ad: 0f 84 79 11 00 00           	je	0x1400a662c <.text+0xa562c>
1400a54b3: b8 b1 00 00 00              	mov	eax, 0xb1
1400a54b8: 3b c8                       	cmp	ecx, eax
1400a54ba: 0f 87 97 09 00 00           	ja	0x1400a5e57 <.text+0xa4e57>
1400a54c0: 0f 84 88 09 00 00           	je	0x1400a5e4e <.text+0xa4e4e>
1400a54c6: 83 f9 57                    	cmp	ecx, 0x57
1400a54c9: 0f 87 b9 04 00 00           	ja	0x1400a5988 <.text+0xa4988>
1400a54cf: 0f 84 aa 04 00 00           	je	0x1400a597f <.text+0xa497f>
1400a54d5: 83 f9 2c                    	cmp	ecx, 0x2c
1400a54d8: 0f 87 5f 02 00 00           	ja	0x1400a573d <.text+0xa473d>
1400a54de: 0f 84 50 02 00 00           	je	0x1400a5734 <.text+0xa4734>
1400a54e4: 83 f9 16                    	cmp	ecx, 0x16
1400a54e7: 0f 87 2b 01 00 00           	ja	0x1400a5618 <.text+0xa4618>
1400a54ed: 0f 84 1c 01 00 00           	je	0x1400a560f <.text+0xa460f>
1400a54f3: 83 f9 0b                    	cmp	ecx, 0xb
1400a54f6: 0f 87 91 00 00 00           	ja	0x1400a558d <.text+0xa458d>
1400a54fc: 0f 84 82 00 00 00           	je	0x1400a5584 <.text+0xa4584>
1400a5502: 83 e9 01                    	sub	ecx, 0x1
1400a5505: 74 74                       	je	0x1400a557b <.text+0xa457b>
1400a5507: 83 e9 01                    	sub	ecx, 0x1
1400a550a: 74 66                       	je	0x1400a5572 <.text+0xa4572>
1400a550c: 83 e9 02                    	sub	ecx, 0x2
1400a550f: 74 58                       	je	0x1400a5569 <.text+0xa4569>
1400a5511: 83 e9 01                    	sub	ecx, 0x1
1400a5514: 74 4a                       	je	0x1400a5560 <.text+0xa4560>
1400a5516: 83 e9 01                    	sub	ecx, 0x1
1400a5519: 74 3c                       	je	0x1400a5557 <.text+0xa4557>
1400a551b: 83 e9 01                    	sub	ecx, 0x1
1400a551e: 74 2e                       	je	0x1400a554e <.text+0xa454e>
1400a5520: 83 e9 01                    	sub	ecx, 0x1
1400a5523: 74 20                       	je	0x1400a5545 <.text+0xa4545>
1400a5525: 83 e9 01                    	sub	ecx, 0x1
1400a5528: 74 12                       	je	0x1400a553c <.text+0xa453c>
1400a552a: 83 f9 01                    	cmp	ecx, 0x1
1400a552d: 0f 85 4e 12 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5533: 48 8d 05 de 87 03 00        	lea	rax, [rip + 0x387de]    # 0x1400ddd18
1400a553a: c3                          	ret
1400a553b: cc                          	int3
1400a553c: 48 8d 05 b5 87 03 00        	lea	rax, [rip + 0x387b5]    # 0x1400ddcf8
1400a5543: c3                          	ret
1400a5544: cc                          	int3
1400a5545: 48 8d 05 cc 6f 03 00        	lea	rax, [rip + 0x36fcc]    # 0x1400dc518
1400a554c: c3                          	ret
1400a554d: cc                          	int3
1400a554e: 48 8d 05 fb 6c 03 00        	lea	rax, [rip + 0x36cfb]    # 0x1400dc250
1400a5555: c3                          	ret
1400a5556: cc                          	int3
1400a5557: 48 8d 05 da 6c 03 00        	lea	rax, [rip + 0x36cda]    # 0x1400dc238
1400a555e: c3                          	ret
1400a555f: cc                          	int3
1400a5560: 48 8d 05 b1 6c 03 00        	lea	rax, [rip + 0x36cb1]    # 0x1400dc218
1400a5567: c3                          	ret
1400a5568: cc                          	int3
1400a5569: 48 8d 05 c0 8e 03 00        	lea	rax, [rip + 0x38ec0]    # 0x1400de430
1400a5570: c3                          	ret
1400a5571: cc                          	int3
1400a5572: 48 8d 05 7f 6c 03 00        	lea	rax, [rip + 0x36c7f]    # 0x1400dc1f8
1400a5579: c3                          	ret
1400a557a: cc                          	int3
1400a557b: 48 8d 05 96 80 03 00        	lea	rax, [rip + 0x38096]    # 0x1400dd618
1400a5582: c3                          	ret
1400a5583: cc                          	int3
1400a5584: 48 8d 05 a5 87 03 00        	lea	rax, [rip + 0x387a5]    # 0x1400ddd30
1400a558b: c3                          	ret
1400a558c: cc                          	int3
1400a558d: 83 e9 0d                    	sub	ecx, 0xd
1400a5590: 74 74                       	je	0x1400a5606 <.text+0xa4606>
1400a5592: 83 e9 01                    	sub	ecx, 0x1
1400a5595: 74 66                       	je	0x1400a55fd <.text+0xa45fd>
1400a5597: 83 e9 01                    	sub	ecx, 0x1
1400a559a: 74 58                       	je	0x1400a55f4 <.text+0xa45f4>
1400a559c: 83 e9 01                    	sub	ecx, 0x1
1400a559f: 74 4a                       	je	0x1400a55eb <.text+0xa45eb>
1400a55a1: 83 e9 01                    	sub	ecx, 0x1
1400a55a4: 74 3c                       	je	0x1400a55e2 <.text+0xa45e2>
1400a55a6: 83 e9 01                    	sub	ecx, 0x1
1400a55a9: 74 2e                       	je	0x1400a55d9 <.text+0xa45d9>
1400a55ab: 83 e9 01                    	sub	ecx, 0x1
1400a55ae: 74 20                       	je	0x1400a55d0 <.text+0xa45d0>
1400a55b0: 83 e9 01                    	sub	ecx, 0x1
1400a55b3: 74 12                       	je	0x1400a55c7 <.text+0xa45c7>
1400a55b5: 83 f9 01                    	cmp	ecx, 0x1
1400a55b8: 0f 85 c3 11 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a55be: 48 8d 05 9b 8d 03 00        	lea	rax, [rip + 0x38d9b]    # 0x1400de360
1400a55c5: c3                          	ret
1400a55c6: cc                          	int3
1400a55c7: 48 8d 05 6a 8d 03 00        	lea	rax, [rip + 0x38d6a]    # 0x1400de338
1400a55ce: c3                          	ret
1400a55cf: cc                          	int3
1400a55d0: 48 8d 05 41 8d 03 00        	lea	rax, [rip + 0x38d41]    # 0x1400de318
1400a55d7: c3                          	ret
1400a55d8: cc                          	int3
1400a55d9: 48 8d 05 40 75 03 00        	lea	rax, [rip + 0x37540]    # 0x1400dcb20
1400a55e0: c3                          	ret
1400a55e1: cc                          	int3
1400a55e2: 48 8d 05 0f 8d 03 00        	lea	rax, [rip + 0x38d0f]    # 0x1400de2f8
1400a55e9: c3                          	ret
1400a55ea: cc                          	int3
1400a55eb: 48 8d 05 ae 8d 03 00        	lea	rax, [rip + 0x38dae]    # 0x1400de3a0
1400a55f2: c3                          	ret
1400a55f3: cc                          	int3
1400a55f4: 48 8d 05 f5 8e 03 00        	lea	rax, [rip + 0x38ef5]    # 0x1400de4f0
1400a55fb: c3                          	ret
1400a55fc: cc                          	int3
1400a55fd: 48 8d 05 c4 8e 03 00        	lea	rax, [rip + 0x38ec4]    # 0x1400de4c8
1400a5604: c3                          	ret
1400a5605: cc                          	int3
1400a5606: 48 8d 05 43 87 03 00        	lea	rax, [rip + 0x38743]    # 0x1400ddd50
1400a560d: c3                          	ret
1400a560e: cc                          	int3
1400a560f: 48 8d 05 72 8d 03 00        	lea	rax, [rip + 0x38d72]    # 0x1400de388
1400a5616: c3                          	ret
1400a5617: cc                          	int3
1400a5618: 83 f9 22                    	cmp	ecx, 0x22
1400a561b: 0f 87 91 00 00 00           	ja	0x1400a56b2 <.text+0xa46b2>
1400a5621: 0f 84 82 00 00 00           	je	0x1400a56a9 <.text+0xa46a9>
1400a5627: 83 e9 17                    	sub	ecx, 0x17
1400a562a: 74 74                       	je	0x1400a56a0 <.text+0xa46a0>
1400a562c: 83 e9 01                    	sub	ecx, 0x1
1400a562f: 74 66                       	je	0x1400a5697 <.text+0xa4697>
1400a5631: 83 e9 01                    	sub	ecx, 0x1
1400a5634: 74 58                       	je	0x1400a568e <.text+0xa468e>
1400a5636: 83 e9 01                    	sub	ecx, 0x1
1400a5639: 74 4a                       	je	0x1400a5685 <.text+0xa4685>
1400a563b: 83 e9 01                    	sub	ecx, 0x1
1400a563e: 74 3c                       	je	0x1400a567c <.text+0xa467c>
1400a5640: 83 e9 01                    	sub	ecx, 0x1
1400a5643: 74 2e                       	je	0x1400a5673 <.text+0xa4673>
1400a5645: 83 e9 03                    	sub	ecx, 0x3
1400a5648: 74 20                       	je	0x1400a566a <.text+0xa466a>
1400a564a: 83 e9 01                    	sub	ecx, 0x1
1400a564d: 74 12                       	je	0x1400a5661 <.text+0xa4661>
1400a564f: 83 f9 01                    	cmp	ecx, 0x1
1400a5652: 0f 85 29 11 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5658: 48 8d 05 c1 73 03 00        	lea	rax, [rip + 0x373c1]    # 0x1400dca20
1400a565f: c3                          	ret
1400a5660: cc                          	int3
1400a5661: 48 8d 05 88 73 03 00        	lea	rax, [rip + 0x37388]    # 0x1400dc9f0
1400a5668: c3                          	ret
1400a5669: cc                          	int3
1400a566a: 48 8d 05 37 8e 03 00        	lea	rax, [rip + 0x38e37]    # 0x1400de4a8
1400a5671: c3                          	ret
1400a5672: cc                          	int3
1400a5673: 48 8d 05 0e 8e 03 00        	lea	rax, [rip + 0x38e0e]    # 0x1400de488
1400a567a: c3                          	ret
1400a567b: cc                          	int3
1400a567c: 48 8d 05 e5 8d 03 00        	lea	rax, [rip + 0x38de5]    # 0x1400de468
1400a5683: c3                          	ret
1400a5684: cc                          	int3
1400a5685: 48 8d 05 84 8d 03 00        	lea	rax, [rip + 0x38d84]    # 0x1400de410
1400a568c: c3                          	ret
1400a568d: cc                          	int3
1400a568e: 48 8d 05 13 78 03 00        	lea	rax, [rip + 0x37813]    # 0x1400dcea8
1400a5695: c3                          	ret
1400a5696: cc                          	int3
1400a5697: 48 8d 05 4a 8d 03 00        	lea	rax, [rip + 0x38d4a]    # 0x1400de3e8
1400a569e: c3                          	ret
1400a569f: cc                          	int3
1400a56a0: 48 8d 05 21 8d 03 00        	lea	rax, [rip + 0x38d21]    # 0x1400de3c8
1400a56a7: c3                          	ret
1400a56a8: cc                          	int3
1400a56a9: 48 8d 05 90 73 03 00        	lea	rax, [rip + 0x37390]    # 0x1400dca40
1400a56b0: c3                          	ret
1400a56b1: cc                          	int3
1400a56b2: 83 e9 23                    	sub	ecx, 0x23
1400a56b5: 74 74                       	je	0x1400a572b <.text+0xa472b>
1400a56b7: 83 e9 01                    	sub	ecx, 0x1
1400a56ba: 74 66                       	je	0x1400a5722 <.text+0xa4722>
1400a56bc: 83 e9 01                    	sub	ecx, 0x1
1400a56bf: 74 58                       	je	0x1400a5719 <.text+0xa4719>
1400a56c1: 83 e9 01                    	sub	ecx, 0x1
1400a56c4: 74 4a                       	je	0x1400a5710 <.text+0xa4710>
1400a56c6: 83 e9 01                    	sub	ecx, 0x1
1400a56c9: 74 3c                       	je	0x1400a5707 <.text+0xa4707>
1400a56cb: 83 e9 01                    	sub	ecx, 0x1
1400a56ce: 74 2e                       	je	0x1400a56fe <.text+0xa46fe>
1400a56d0: 83 e9 01                    	sub	ecx, 0x1
1400a56d3: 74 20                       	je	0x1400a56f5 <.text+0xa46f5>
1400a56d5: 83 e9 01                    	sub	ecx, 0x1
1400a56d8: 74 12                       	je	0x1400a56ec <.text+0xa46ec>
1400a56da: 83 f9 01                    	cmp	ecx, 0x1
1400a56dd: 0f 85 9e 10 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a56e3: 48 8d 05 26 7e 03 00        	lea	rax, [rip + 0x37e26]    # 0x1400dd510
1400a56ea: c3                          	ret
1400a56eb: cc                          	int3
1400a56ec: 48 8d 05 ad 6f 03 00        	lea	rax, [rip + 0x36fad]    # 0x1400dc6a0
1400a56f3: c3                          	ret
1400a56f4: cc                          	int3
1400a56f5: 48 8d 05 dc 76 03 00        	lea	rax, [rip + 0x376dc]    # 0x1400dcdd8
1400a56fc: c3                          	ret
1400a56fd: cc                          	int3
1400a56fe: 48 8d 05 5b 6f 03 00        	lea	rax, [rip + 0x36f5b]    # 0x1400dc660
1400a5705: c3                          	ret
1400a5706: cc                          	int3
1400a5707: 48 8d 05 ca 73 03 00        	lea	rax, [rip + 0x373ca]    # 0x1400dcad8
1400a570e: c3                          	ret
1400a570f: cc                          	int3
1400a5710: 48 8d 05 d9 73 03 00        	lea	rax, [rip + 0x373d9]    # 0x1400dcaf0
1400a5717: c3                          	ret
1400a5718: cc                          	int3
1400a5719: 48 8d 05 80 73 03 00        	lea	rax, [rip + 0x37380]    # 0x1400dcaa0
1400a5720: c3                          	ret
1400a5721: cc                          	int3
1400a5722: 48 8d 05 4f 73 03 00        	lea	rax, [rip + 0x3734f]    # 0x1400dca78
1400a5729: c3                          	ret
1400a572a: cc                          	int3
1400a572b: 48 8d 05 2e 73 03 00        	lea	rax, [rip + 0x3732e]    # 0x1400dca60
1400a5732: c3                          	ret
1400a5733: cc                          	int3
1400a5734: 48 8d 05 2d 6b 03 00        	lea	rax, [rip + 0x36b2d]    # 0x1400dc268
1400a573b: c3                          	ret
1400a573c: cc                          	int3
1400a573d: 83 f9 41                    	cmp	ecx, 0x41
1400a5740: 0f 87 2b 01 00 00           	ja	0x1400a5871 <.text+0xa4871>
1400a5746: 0f 84 1c 01 00 00           	je	0x1400a5868 <.text+0xa4868>
1400a574c: 83 f9 37                    	cmp	ecx, 0x37
1400a574f: 0f 87 91 00 00 00           	ja	0x1400a57e6 <.text+0xa47e6>
1400a5755: 0f 84 82 00 00 00           	je	0x1400a57dd <.text+0xa47dd>
1400a575b: 83 e9 2d                    	sub	ecx, 0x2d
1400a575e: 74 74                       	je	0x1400a57d4 <.text+0xa47d4>
1400a5760: 83 e9 01                    	sub	ecx, 0x1
1400a5763: 74 66                       	je	0x1400a57cb <.text+0xa47cb>
1400a5765: 83 e9 01                    	sub	ecx, 0x1
1400a5768: 74 58                       	je	0x1400a57c2 <.text+0xa47c2>
1400a576a: 83 e9 01                    	sub	ecx, 0x1
1400a576d: 74 4a                       	je	0x1400a57b9 <.text+0xa47b9>
1400a576f: 83 e9 01                    	sub	ecx, 0x1
1400a5772: 74 3c                       	je	0x1400a57b0 <.text+0xa47b0>
1400a5774: 83 e9 02                    	sub	ecx, 0x2
1400a5777: 74 2e                       	je	0x1400a57a7 <.text+0xa47a7>
1400a5779: 83 e9 01                    	sub	ecx, 0x1
1400a577c: 74 20                       	je	0x1400a579e <.text+0xa479e>
1400a577e: 83 e9 01                    	sub	ecx, 0x1
1400a5781: 74 12                       	je	0x1400a5795 <.text+0xa4795>
1400a5783: 83 f9 01                    	cmp	ecx, 0x1
1400a5786: 0f 85 f5 0f 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a578c: 48 8d 05 ad 6c 03 00        	lea	rax, [rip + 0x36cad]    # 0x1400dc440
1400a5793: c3                          	ret
1400a5794: cc                          	int3
1400a5795: 48 8d 05 24 77 03 00        	lea	rax, [rip + 0x37724]    # 0x1400dcec0
1400a579c: c3                          	ret
1400a579d: cc                          	int3
1400a579e: 48 8d 05 3b 6c 03 00        	lea	rax, [rip + 0x36c3b]    # 0x1400dc3e0
1400a57a5: c3                          	ret
1400a57a6: cc                          	int3
1400a57a7: 48 8d 05 12 6c 03 00        	lea	rax, [rip + 0x36c12]    # 0x1400dc3c0
1400a57ae: c3                          	ret
1400a57af: cc                          	int3
1400a57b0: 48 8d 05 79 90 03 00        	lea	rax, [rip + 0x39079]    # 0x1400de830
1400a57b7: c3                          	ret
1400a57b8: cc                          	int3
1400a57b9: 48 8d 05 50 90 03 00        	lea	rax, [rip + 0x39050]    # 0x1400de810
1400a57c0: c3                          	ret
1400a57c1: cc                          	int3
1400a57c2: 48 8d 05 9f 76 03 00        	lea	rax, [rip + 0x3769f]    # 0x1400dce68
1400a57c9: c3                          	ret
1400a57ca: cc                          	int3
1400a57cb: 48 8d 05 be 88 03 00        	lea	rax, [rip + 0x388be]    # 0x1400de090
1400a57d2: c3                          	ret
1400a57d3: cc                          	int3
1400a57d4: 48 8d 05 e5 8f 03 00        	lea	rax, [rip + 0x38fe5]    # 0x1400de7c0
1400a57db: c3                          	ret
1400a57dc: cc                          	int3
1400a57dd: 48 8d 05 64 74 03 00        	lea	rax, [rip + 0x37464]    # 0x1400dcc48
1400a57e4: c3                          	ret
1400a57e5: cc                          	int3
1400a57e6: 83 e9 38                    	sub	ecx, 0x38
1400a57e9: 74 74                       	je	0x1400a585f <.text+0xa485f>
1400a57eb: 83 e9 01                    	sub	ecx, 0x1
1400a57ee: 74 66                       	je	0x1400a5856 <.text+0xa4856>
1400a57f0: 83 e9 01                    	sub	ecx, 0x1
1400a57f3: 74 58                       	je	0x1400a584d <.text+0xa484d>
1400a57f5: 83 e9 01                    	sub	ecx, 0x1
1400a57f8: 74 4a                       	je	0x1400a5844 <.text+0xa4844>
1400a57fa: 83 e9 01                    	sub	ecx, 0x1
1400a57fd: 74 3c                       	je	0x1400a583b <.text+0xa483b>
1400a57ff: 83 e9 01                    	sub	ecx, 0x1
1400a5802: 74 2e                       	je	0x1400a5832 <.text+0xa4832>
1400a5804: 83 e9 01                    	sub	ecx, 0x1
1400a5807: 74 20                       	je	0x1400a5829 <.text+0xa4829>
1400a5809: 83 e9 01                    	sub	ecx, 0x1
1400a580c: 74 12                       	je	0x1400a5820 <.text+0xa4820>
1400a580e: 83 f9 01                    	cmp	ecx, 0x1
1400a5811: 0f 85 6a 0f 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5817: 48 8d 05 a2 8e 03 00        	lea	rax, [rip + 0x38ea2]    # 0x1400de6c0
1400a581e: c3                          	ret
1400a581f: cc                          	int3
1400a5820: 48 8d 05 61 8e 03 00        	lea	rax, [rip + 0x38e61]    # 0x1400de688
1400a5827: c3                          	ret
1400a5828: cc                          	int3
1400a5829: 48 8d 05 f0 6e 03 00        	lea	rax, [rip + 0x36ef0]    # 0x1400dc720
1400a5830: c3                          	ret
1400a5831: cc                          	int3
1400a5832: 48 8d 05 bf 6e 03 00        	lea	rax, [rip + 0x36ebf]    # 0x1400dc6f8
1400a5839: c3                          	ret
1400a583a: cc                          	int3
1400a583b: 48 8d 05 9e 6e 03 00        	lea	rax, [rip + 0x36e9e]    # 0x1400dc6e0
1400a5842: c3                          	ret
1400a5843: cc                          	int3
1400a5844: 48 8d 05 bd 69 03 00        	lea	rax, [rip + 0x369bd]    # 0x1400dc208
1400a584b: c3                          	ret
1400a584c: cc                          	int3
1400a584d: 48 8d 05 94 7b 03 00        	lea	rax, [rip + 0x37b94]    # 0x1400dd3e8
1400a5854: c3                          	ret
1400a5855: cc                          	int3
1400a5856: 48 8d 05 4b 84 03 00        	lea	rax, [rip + 0x3844b]    # 0x1400ddca8
1400a585d: c3                          	ret
1400a585e: cc                          	int3
1400a585f: 48 8d 05 02 74 03 00        	lea	rax, [rip + 0x37402]    # 0x1400dcc68
1400a5866: c3                          	ret
1400a5867: cc                          	int3
1400a5868: 48 8d 05 49 84 03 00        	lea	rax, [rip + 0x38449]    # 0x1400ddcb8
1400a586f: c3                          	ret
1400a5870: cc                          	int3
1400a5871: 83 f9 4e                    	cmp	ecx, 0x4e
1400a5874: 0f 87 91 00 00 00           	ja	0x1400a590b <.text+0xa490b>
1400a587a: 0f 84 82 00 00 00           	je	0x1400a5902 <.text+0xa4902>
1400a5880: 83 e9 42                    	sub	ecx, 0x42
1400a5883: 74 74                       	je	0x1400a58f9 <.text+0xa48f9>
1400a5885: 83 e9 02                    	sub	ecx, 0x2
1400a5888: 74 66                       	je	0x1400a58f0 <.text+0xa48f0>
1400a588a: 83 e9 03                    	sub	ecx, 0x3
1400a588d: 74 58                       	je	0x1400a58e7 <.text+0xa48e7>
1400a588f: 83 e9 01                    	sub	ecx, 0x1
1400a5892: 74 4a                       	je	0x1400a58de <.text+0xa48de>
1400a5894: 83 e9 01                    	sub	ecx, 0x1
1400a5897: 74 3c                       	je	0x1400a58d5 <.text+0xa48d5>
1400a5899: 83 e9 01                    	sub	ecx, 0x1
1400a589c: 74 2e                       	je	0x1400a58cc <.text+0xa48cc>
1400a589e: 83 e9 01                    	sub	ecx, 0x1
1400a58a1: 74 20                       	je	0x1400a58c3 <.text+0xa48c3>
1400a58a3: 83 e9 01                    	sub	ecx, 0x1
1400a58a6: 74 12                       	je	0x1400a58ba <.text+0xa48ba>
1400a58a8: 83 f9 01                    	cmp	ecx, 0x1
1400a58ab: 0f 85 d0 0e 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a58b1: 48 8d 05 08 92 03 00        	lea	rax, [rip + 0x39208]    # 0x1400deac0
1400a58b8: c3                          	ret
1400a58b9: cc                          	int3
1400a58ba: 48 8d 05 df 91 03 00        	lea	rax, [rip + 0x391df]    # 0x1400deaa0
1400a58c1: c3                          	ret
1400a58c2: cc                          	int3
1400a58c3: 48 8d 05 6e 90 03 00        	lea	rax, [rip + 0x3906e]    # 0x1400de938
1400a58ca: c3                          	ret
1400a58cb: cc                          	int3
1400a58cc: 48 8d 05 9d 8f 03 00        	lea	rax, [rip + 0x38f9d]    # 0x1400de870
1400a58d3: c3                          	ret
1400a58d4: cc                          	int3
1400a58d5: 48 8d 05 74 8f 03 00        	lea	rax, [rip + 0x38f74]    # 0x1400de850
1400a58dc: c3                          	ret
1400a58dd: cc                          	int3
1400a58de: 48 8d 05 cb 6f 03 00        	lea	rax, [rip + 0x36fcb]    # 0x1400dc8b0
1400a58e5: c3                          	ret
1400a58e6: cc                          	int3
1400a58e7: 48 8d 05 da 70 03 00        	lea	rax, [rip + 0x370da]    # 0x1400dc9c8
1400a58ee: c3                          	ret
1400a58ef: cc                          	int3
1400a58f0: 48 8d 05 01 6f 03 00        	lea	rax, [rip + 0x36f01]    # 0x1400dc7f8
1400a58f7: c3                          	ret
1400a58f8: cc                          	int3
1400a58f9: 48 8d 05 08 72 03 00        	lea	rax, [rip + 0x37208]    # 0x1400dcb08
1400a5900: c3                          	ret
1400a5901: cc                          	int3
1400a5902: 48 8d 05 cf 91 03 00        	lea	rax, [rip + 0x391cf]    # 0x1400dead8
1400a5909: c3                          	ret
1400a590a: cc                          	int3
1400a590b: 83 e9 4f                    	sub	ecx, 0x4f
1400a590e: 74 66                       	je	0x1400a5976 <.text+0xa4976>
1400a5910: 83 e9 01                    	sub	ecx, 0x1
1400a5913: 74 58                       	je	0x1400a596d <.text+0xa496d>
1400a5915: 83 e9 01                    	sub	ecx, 0x1
1400a5918: 74 4a                       	je	0x1400a5964 <.text+0xa4964>
1400a591a: 83 e9 01                    	sub	ecx, 0x1
1400a591d: 74 3c                       	je	0x1400a595b <.text+0xa495b>
1400a591f: 83 e9 01                    	sub	ecx, 0x1
1400a5922: 74 2e                       	je	0x1400a5952 <.text+0xa4952>
1400a5924: 83 e9 01                    	sub	ecx, 0x1
1400a5927: 74 20                       	je	0x1400a5949 <.text+0xa4949>
1400a5929: 83 e9 01                    	sub	ecx, 0x1
1400a592c: 74 12                       	je	0x1400a5940 <.text+0xa4940>
1400a592e: 83 f9 01                    	cmp	ecx, 0x1
1400a5931: 0f 85 4a 0e 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5937: 48 8d 05 a2 73 03 00        	lea	rax, [rip + 0x373a2]    # 0x1400dcce0
1400a593e: c3                          	ret
1400a593f: cc                          	int3
1400a5940: 48 8d 05 71 73 03 00        	lea	rax, [rip + 0x37371]    # 0x1400dccb8
1400a5947: c3                          	ret
1400a5948: cc                          	int3
1400a5949: 48 8d 05 c0 6f 03 00        	lea	rax, [rip + 0x36fc0]    # 0x1400dc910
1400a5950: c3                          	ret
1400a5951: cc                          	int3
1400a5952: 48 8d 05 97 6f 03 00        	lea	rax, [rip + 0x36f97]    # 0x1400dc8f0
1400a5959: c3                          	ret
1400a595a: cc                          	int3
1400a595b: 48 8d 05 6e 6f 03 00        	lea	rax, [rip + 0x36f6e]    # 0x1400dc8d0
1400a5962: c3                          	ret
1400a5963: cc                          	int3
1400a5964: 48 8d 05 ed 8f 03 00        	lea	rax, [rip + 0x38fed]    # 0x1400de958
1400a596b: c3                          	ret
1400a596c: cc                          	int3
1400a596d: 48 8d 05 84 8f 03 00        	lea	rax, [rip + 0x38f84]    # 0x1400de8f8
1400a5974: c3                          	ret
1400a5975: cc                          	int3
1400a5976: 48 8d 05 4b 8f 03 00        	lea	rax, [rip + 0x38f4b]    # 0x1400de8c8
1400a597d: c3                          	ret
1400a597e: cc                          	int3
1400a597f: 48 8d 05 f2 73 03 00        	lea	rax, [rip + 0x373f2]    # 0x1400dcd78
1400a5986: c3                          	ret
1400a5987: cc                          	int3
1400a5988: b8 84 00 00 00              	mov	eax, 0x84
1400a598d: 3b c8                       	cmp	ecx, eax
1400a598f: 0f 87 5f 02 00 00           	ja	0x1400a5bf4 <.text+0xa4bf4>
1400a5995: 0f 84 50 02 00 00           	je	0x1400a5beb <.text+0xa4beb>
1400a599b: 83 f9 6e                    	cmp	ecx, 0x6e
1400a599e: 0f 87 2b 01 00 00           	ja	0x1400a5acf <.text+0xa4acf>
1400a59a4: 0f 84 1c 01 00 00           	je	0x1400a5ac6 <.text+0xa4ac6>
1400a59aa: 83 f9 62                    	cmp	ecx, 0x62
1400a59ad: 0f 87 91 00 00 00           	ja	0x1400a5a44 <.text+0xa4a44>
1400a59b3: 0f 84 82 00 00 00           	je	0x1400a5a3b <.text+0xa4a3b>
1400a59b9: 83 e9 58                    	sub	ecx, 0x58
1400a59bc: 74 74                       	je	0x1400a5a32 <.text+0xa4a32>
1400a59be: 83 e9 01                    	sub	ecx, 0x1
1400a59c1: 74 66                       	je	0x1400a5a29 <.text+0xa4a29>
1400a59c3: 83 e9 02                    	sub	ecx, 0x2
1400a59c6: 74 58                       	je	0x1400a5a20 <.text+0xa4a20>
1400a59c8: 83 e9 01                    	sub	ecx, 0x1
1400a59cb: 74 4a                       	je	0x1400a5a17 <.text+0xa4a17>
1400a59cd: 83 e9 01                    	sub	ecx, 0x1
1400a59d0: 74 3c                       	je	0x1400a5a0e <.text+0xa4a0e>
1400a59d2: 83 e9 01                    	sub	ecx, 0x1
1400a59d5: 74 2e                       	je	0x1400a5a05 <.text+0xa4a05>
1400a59d7: 83 e9 01                    	sub	ecx, 0x1
1400a59da: 74 20                       	je	0x1400a59fc <.text+0xa49fc>
1400a59dc: 83 e9 01                    	sub	ecx, 0x1
1400a59df: 74 12                       	je	0x1400a59f3 <.text+0xa49f3>
1400a59e1: 83 f9 01                    	cmp	ecx, 0x1
1400a59e4: 0f 85 97 0d 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a59ea: 48 8d 05 1f 76 03 00        	lea	rax, [rip + 0x3761f]    # 0x1400dd010
1400a59f1: c3                          	ret
1400a59f2: cc                          	int3
1400a59f3: 48 8d 05 16 6e 03 00        	lea	rax, [rip + 0x36e16]    # 0x1400dc810
1400a59fa: c3                          	ret
1400a59fb: cc                          	int3
1400a59fc: 48 8d 05 9d 75 03 00        	lea	rax, [rip + 0x3759d]    # 0x1400dcfa0
1400a5a03: c3                          	ret
1400a5a04: cc                          	int3
1400a5a05: 48 8d 05 6c 75 03 00        	lea	rax, [rip + 0x3756c]    # 0x1400dcf78
1400a5a0c: c3                          	ret
1400a5a0d: cc                          	int3
1400a5a0e: 48 8d 05 3b 75 03 00        	lea	rax, [rip + 0x3753b]    # 0x1400dcf50
1400a5a15: c3                          	ret
1400a5a16: cc                          	int3
1400a5a17: 48 8d 05 0a 75 03 00        	lea	rax, [rip + 0x3750a]    # 0x1400dcf28
1400a5a1e: c3                          	ret
1400a5a1f: cc                          	int3
1400a5a20: 48 8d 05 d9 74 03 00        	lea	rax, [rip + 0x374d9]    # 0x1400dcf00
1400a5a27: c3                          	ret
1400a5a28: cc                          	int3
1400a5a29: 48 8d 05 a0 71 03 00        	lea	rax, [rip + 0x371a0]    # 0x1400dcbd0
1400a5a30: c3                          	ret
1400a5a31: cc                          	int3
1400a5a32: 48 8d 05 3f 8f 03 00        	lea	rax, [rip + 0x38f3f]    # 0x1400de978
1400a5a39: c3                          	ret
1400a5a3a: cc                          	int3
1400a5a3b: 48 8d 05 f6 75 03 00        	lea	rax, [rip + 0x375f6]    # 0x1400dd038
1400a5a42: c3                          	ret
1400a5a43: cc                          	int3
1400a5a44: 83 e9 63                    	sub	ecx, 0x63
1400a5a47: 74 74                       	je	0x1400a5abd <.text+0xa4abd>
1400a5a49: 83 e9 01                    	sub	ecx, 0x1
1400a5a4c: 74 66                       	je	0x1400a5ab4 <.text+0xa4ab4>
1400a5a4e: 83 e9 01                    	sub	ecx, 0x1
1400a5a51: 74 58                       	je	0x1400a5aab <.text+0xa4aab>
1400a5a53: 83 e9 01                    	sub	ecx, 0x1
1400a5a56: 74 4a                       	je	0x1400a5aa2 <.text+0xa4aa2>
1400a5a58: 83 e9 02                    	sub	ecx, 0x2
1400a5a5b: 74 3c                       	je	0x1400a5a99 <.text+0xa4a99>
1400a5a5d: 83 e9 02                    	sub	ecx, 0x2
1400a5a60: 74 2e                       	je	0x1400a5a90 <.text+0xa4a90>
1400a5a62: 83 e9 01                    	sub	ecx, 0x1
1400a5a65: 74 20                       	je	0x1400a5a87 <.text+0xa4a87>
1400a5a67: 83 e9 01                    	sub	ecx, 0x1
1400a5a6a: 74 12                       	je	0x1400a5a7e <.text+0xa4a7e>
1400a5a6c: 83 f9 01                    	cmp	ecx, 0x1
1400a5a6f: 0f 85 0c 0d 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5a75: 48 8d 05 1c 6a 03 00        	lea	rax, [rip + 0x36a1c]    # 0x1400dc498
1400a5a7c: c3                          	ret
1400a5a7d: cc                          	int3
1400a5a7e: 48 8d 05 0b 76 03 00        	lea	rax, [rip + 0x3760b]    # 0x1400dd090
1400a5a85: c3                          	ret
1400a5a86: cc                          	int3
1400a5a87: 48 8d 05 42 75 03 00        	lea	rax, [rip + 0x37542]    # 0x1400dcfd0
1400a5a8e: c3                          	ret
1400a5a8f: cc                          	int3
1400a5a90: 48 8d 05 61 75 03 00        	lea	rax, [rip + 0x37561]    # 0x1400dcff8
1400a5a97: c3                          	ret
1400a5a98: cc                          	int3
1400a5a99: 48 8d 05 38 91 03 00        	lea	rax, [rip + 0x39138]    # 0x1400debd8
1400a5aa0: c3                          	ret
1400a5aa1: cc                          	int3
1400a5aa2: 48 8d 05 5f 77 03 00        	lea	rax, [rip + 0x3775f]    # 0x1400dd208
1400a5aa9: c3                          	ret
1400a5aaa: cc                          	int3
1400a5aab: 48 8d 05 de 90 03 00        	lea	rax, [rip + 0x390de]    # 0x1400deb90
1400a5ab2: c3                          	ret
1400a5ab3: cc                          	int3
1400a5ab4: 48 8d 05 3d 71 03 00        	lea	rax, [rip + 0x3713d]    # 0x1400dcbf8
1400a5abb: c3                          	ret
1400a5abc: cc                          	int3
1400a5abd: 48 8d 05 9c 75 03 00        	lea	rax, [rip + 0x3759c]    # 0x1400dd060
1400a5ac4: c3                          	ret
1400a5ac5: cc                          	int3
1400a5ac6: 48 8d 05 f3 82 03 00        	lea	rax, [rip + 0x382f3]    # 0x1400dddc0
1400a5acd: c3                          	ret
1400a5ace: cc                          	int3
1400a5acf: 83 f9 79                    	cmp	ecx, 0x79
1400a5ad2: 0f 87 91 00 00 00           	ja	0x1400a5b69 <.text+0xa4b69>
1400a5ad8: 0f 84 82 00 00 00           	je	0x1400a5b60 <.text+0xa4b60>
1400a5ade: 83 e9 6f                    	sub	ecx, 0x6f
1400a5ae1: 74 74                       	je	0x1400a5b57 <.text+0xa4b57>
1400a5ae3: 83 e9 01                    	sub	ecx, 0x1
1400a5ae6: 74 66                       	je	0x1400a5b4e <.text+0xa4b4e>
1400a5ae8: 83 e9 01                    	sub	ecx, 0x1
1400a5aeb: 74 58                       	je	0x1400a5b45 <.text+0xa4b45>
1400a5aed: 83 e9 01                    	sub	ecx, 0x1
1400a5af0: 74 4a                       	je	0x1400a5b3c <.text+0xa4b3c>
1400a5af2: 83 e9 01                    	sub	ecx, 0x1
1400a5af5: 74 3c                       	je	0x1400a5b33 <.text+0xa4b33>
1400a5af7: 83 e9 02                    	sub	ecx, 0x2
1400a5afa: 74 2e                       	je	0x1400a5b2a <.text+0xa4b2a>
1400a5afc: 83 e9 01                    	sub	ecx, 0x1
1400a5aff: 74 20                       	je	0x1400a5b21 <.text+0xa4b21>
1400a5b01: 83 e9 01                    	sub	ecx, 0x1
1400a5b04: 74 12                       	je	0x1400a5b18 <.text+0xa4b18>
1400a5b06: 83 f9 01                    	cmp	ecx, 0x1
1400a5b09: 0f 85 72 0c 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5b0f: 48 8d 05 7a 73 03 00        	lea	rax, [rip + 0x3737a]    # 0x1400dce90
1400a5b16: c3                          	ret
1400a5b17: cc                          	int3
1400a5b18: 48 8d 05 a9 77 03 00        	lea	rax, [rip + 0x377a9]    # 0x1400dd2c8
1400a5b1f: c3                          	ret
1400a5b20: cc                          	int3
1400a5b21: 48 8d 05 10 73 03 00        	lea	rax, [rip + 0x37310]    # 0x1400dce38
1400a5b28: c3                          	ret
1400a5b29: cc                          	int3
1400a5b2a: 48 8d 05 27 83 03 00        	lea	rax, [rip + 0x38327]    # 0x1400dde58
1400a5b31: c3                          	ret
1400a5b32: cc                          	int3
1400a5b33: 48 8d 05 06 83 03 00        	lea	rax, [rip + 0x38306]    # 0x1400dde40
1400a5b3a: c3                          	ret
1400a5b3b: cc                          	int3
1400a5b3c: 48 8d 05 75 85 03 00        	lea	rax, [rip + 0x38575]    # 0x1400de0b8
1400a5b43: c3                          	ret
1400a5b44: cc                          	int3
1400a5b45: 48 8d 05 0c 84 03 00        	lea	rax, [rip + 0x3840c]    # 0x1400ddf58
1400a5b4c: c3                          	ret
1400a5b4d: cc                          	int3
1400a5b4e: 48 8d 05 93 7e 03 00        	lea	rax, [rip + 0x37e93]    # 0x1400dd9e8
1400a5b55: c3                          	ret
1400a5b56: cc                          	int3
1400a5b57: 48 8d 05 02 6a 03 00        	lea	rax, [rip + 0x36a02]    # 0x1400dc560
1400a5b5e: c3                          	ret
1400a5b5f: cc                          	int3
1400a5b60: 48 8d 05 b1 6a 03 00        	lea	rax, [rip + 0x36ab1]    # 0x1400dc618
1400a5b67: c3                          	ret
1400a5b68: cc                          	int3
1400a5b69: 83 e9 7a                    	sub	ecx, 0x7a
1400a5b6c: 74 74                       	je	0x1400a5be2 <.text+0xa4be2>
1400a5b6e: 83 e9 01                    	sub	ecx, 0x1
1400a5b71: 74 66                       	je	0x1400a5bd9 <.text+0xa4bd9>
1400a5b73: 83 e9 01                    	sub	ecx, 0x1
1400a5b76: 74 58                       	je	0x1400a5bd0 <.text+0xa4bd0>
1400a5b78: 83 e9 01                    	sub	ecx, 0x1
1400a5b7b: 74 4a                       	je	0x1400a5bc7 <.text+0xa4bc7>
1400a5b7d: 83 e9 01                    	sub	ecx, 0x1
1400a5b80: 74 3c                       	je	0x1400a5bbe <.text+0xa4bbe>
1400a5b82: 83 e9 02                    	sub	ecx, 0x2
1400a5b85: 74 2e                       	je	0x1400a5bb5 <.text+0xa4bb5>
1400a5b87: 83 e9 01                    	sub	ecx, 0x1
1400a5b8a: 74 20                       	je	0x1400a5bac <.text+0xa4bac>
1400a5b8c: 83 e9 01                    	sub	ecx, 0x1
1400a5b8f: 74 12                       	je	0x1400a5ba3 <.text+0xa4ba3>
1400a5b91: 83 f9 01                    	cmp	ecx, 0x1
1400a5b94: 0f 85 e7 0b 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5b9a: 48 8d 05 47 69 03 00        	lea	rax, [rip + 0x36947]    # 0x1400dc4e8
1400a5ba1: c3                          	ret
1400a5ba2: cc                          	int3
1400a5ba3: 48 8d 05 9e 6b 03 00        	lea	rax, [rip + 0x36b9e]    # 0x1400dc748
1400a5baa: c3                          	ret
1400a5bab: cc                          	int3
1400a5bac: 48 8d 05 bd 6c 03 00        	lea	rax, [rip + 0x36cbd]    # 0x1400dc870
1400a5bb3: c3                          	ret
1400a5bb4: cc                          	int3
1400a5bb5: 48 8d 05 04 84 03 00        	lea	rax, [rip + 0x38404]    # 0x1400ddfc0
1400a5bbc: c3                          	ret
1400a5bbd: cc                          	int3
1400a5bbe: 48 8d 05 fb 69 03 00        	lea	rax, [rip + 0x369fb]    # 0x1400dc5c0
1400a5bc5: c3                          	ret
1400a5bc6: cc                          	int3
1400a5bc7: 48 8d 05 92 84 03 00        	lea	rax, [rip + 0x38492]    # 0x1400de060
1400a5bce: c3                          	ret
1400a5bcf: cc                          	int3
1400a5bd0: 48 8d 05 39 82 03 00        	lea	rax, [rip + 0x38239]    # 0x1400dde10
1400a5bd7: c3                          	ret
1400a5bd8: cc                          	int3
1400a5bd9: 48 8d 05 e0 68 03 00        	lea	rax, [rip + 0x368e0]    # 0x1400dc4c0
1400a5be0: c3                          	ret
1400a5be1: cc                          	int3
1400a5be2: 48 8d 05 07 84 03 00        	lea	rax, [rip + 0x38407]    # 0x1400ddff0
1400a5be9: c3                          	ret
1400a5bea: cc                          	int3
1400a5beb: 48 8d 05 b6 76 03 00        	lea	rax, [rip + 0x376b6]    # 0x1400dd2a8
1400a5bf2: c3                          	ret
1400a5bf3: cc                          	int3
1400a5bf4: b8 9c 00 00 00              	mov	eax, 0x9c
1400a5bf9: 3b c8                       	cmp	ecx, eax
1400a5bfb: 0f 87 35 01 00 00           	ja	0x1400a5d36 <.text+0xa4d36>
1400a5c01: 0f 84 26 01 00 00           	je	0x1400a5d2d <.text+0xa4d2d>
1400a5c07: b8 92 00 00 00              	mov	eax, 0x92
1400a5c0c: 3b c8                       	cmp	ecx, eax
1400a5c0e: 0f 87 94 00 00 00           	ja	0x1400a5ca8 <.text+0xa4ca8>
1400a5c14: 0f 84 85 00 00 00           	je	0x1400a5c9f <.text+0xa4c9f>
1400a5c1a: 81 e9 85 00 00 00           	sub	ecx, 0x85
1400a5c20: 74 74                       	je	0x1400a5c96 <.text+0xa4c96>
1400a5c22: 83 e9 01                    	sub	ecx, 0x1
1400a5c25: 74 66                       	je	0x1400a5c8d <.text+0xa4c8d>
1400a5c27: 83 e9 01                    	sub	ecx, 0x1
1400a5c2a: 74 58                       	je	0x1400a5c84 <.text+0xa4c84>
1400a5c2c: 83 e9 01                    	sub	ecx, 0x1
1400a5c2f: 74 4a                       	je	0x1400a5c7b <.text+0xa4c7b>
1400a5c31: 83 e9 02                    	sub	ecx, 0x2
1400a5c34: 74 3c                       	je	0x1400a5c72 <.text+0xa4c72>
1400a5c36: 83 e9 01                    	sub	ecx, 0x1
1400a5c39: 74 2e                       	je	0x1400a5c69 <.text+0xa4c69>
1400a5c3b: 83 e9 04                    	sub	ecx, 0x4
1400a5c3e: 74 20                       	je	0x1400a5c60 <.text+0xa4c60>
1400a5c40: 83 e9 01                    	sub	ecx, 0x1
1400a5c43: 74 12                       	je	0x1400a5c57 <.text+0xa4c57>
1400a5c45: 83 f9 01                    	cmp	ecx, 0x1
1400a5c48: 0f 85 33 0b 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5c4e: 48 8d 05 9b 81 03 00        	lea	rax, [rip + 0x3819b]    # 0x1400dddf0
1400a5c55: c3                          	ret
1400a5c56: cc                          	int3
1400a5c57: 48 8d 05 ba 83 03 00        	lea	rax, [rip + 0x383ba]    # 0x1400de018
1400a5c5e: c3                          	ret
1400a5c5f: cc                          	int3
1400a5c60: 48 8d 05 41 6b 03 00        	lea	rax, [rip + 0x36b41]    # 0x1400dc7a8
1400a5c67: c3                          	ret
1400a5c68: cc                          	int3
1400a5c69: 48 8d 05 f0 67 03 00        	lea	rax, [rip + 0x367f0]    # 0x1400dc460
1400a5c70: c3                          	ret
1400a5c71: cc                          	int3
1400a5c72: 48 8d 05 ff 75 03 00        	lea	rax, [rip + 0x375ff]    # 0x1400dd278
1400a5c79: c3                          	ret
1400a5c7a: cc                          	int3
1400a5c7b: 48 8d 05 0e 69 03 00        	lea	rax, [rip + 0x3690e]    # 0x1400dc590
1400a5c82: c3                          	ret
1400a5c83: cc                          	int3
1400a5c84: 48 8d 05 5d 69 03 00        	lea	rax, [rip + 0x3695d]    # 0x1400dc5e8
1400a5c8b: c3                          	ret
1400a5c8c: cc                          	int3
1400a5c8d: 48 8d 05 84 7d 03 00        	lea	rax, [rip + 0x37d84]    # 0x1400dda18
1400a5c94: c3                          	ret
1400a5c95: cc                          	int3
1400a5c96: 48 8d 05 d3 81 03 00        	lea	rax, [rip + 0x381d3]    # 0x1400dde70
1400a5c9d: c3                          	ret
1400a5c9e: cc                          	int3
1400a5c9f: 48 8d 05 9a 7d 03 00        	lea	rax, [rip + 0x37d9a]    # 0x1400dda40
1400a5ca6: c3                          	ret
1400a5ca7: cc                          	int3
1400a5ca8: 81 e9 93 00 00 00           	sub	ecx, 0x93
1400a5cae: 74 74                       	je	0x1400a5d24 <.text+0xa4d24>
1400a5cb0: 83 e9 01                    	sub	ecx, 0x1
1400a5cb3: 74 66                       	je	0x1400a5d1b <.text+0xa4d1b>
1400a5cb5: 83 e9 01                    	sub	ecx, 0x1
1400a5cb8: 74 58                       	je	0x1400a5d12 <.text+0xa4d12>
1400a5cba: 83 e9 01                    	sub	ecx, 0x1
1400a5cbd: 74 4a                       	je	0x1400a5d09 <.text+0xa4d09>
1400a5cbf: 83 e9 01                    	sub	ecx, 0x1
1400a5cc2: 74 3c                       	je	0x1400a5d00 <.text+0xa4d00>
1400a5cc4: 83 e9 01                    	sub	ecx, 0x1
1400a5cc7: 74 2e                       	je	0x1400a5cf7 <.text+0xa4cf7>
1400a5cc9: 83 e9 01                    	sub	ecx, 0x1
1400a5ccc: 74 20                       	je	0x1400a5cee <.text+0xa4cee>
1400a5cce: 83 e9 01                    	sub	ecx, 0x1
1400a5cd1: 74 12                       	je	0x1400a5ce5 <.text+0xa4ce5>
1400a5cd3: 83 f9 01                    	cmp	ecx, 0x1
1400a5cd6: 0f 85 a5 0a 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5cdc: 48 8d 05 4d 75 03 00        	lea	rax, [rip + 0x3754d]    # 0x1400dd230
1400a5ce3: c3                          	ret
1400a5ce4: cc                          	int3
1400a5ce5: 48 8d 05 54 6e 03 00        	lea	rax, [rip + 0x36e54]    # 0x1400dcb40
1400a5cec: c3                          	ret
1400a5ced: cc                          	int3
1400a5cee: 48 8d 05 2b 67 03 00        	lea	rax, [rip + 0x3672b]    # 0x1400dc420
1400a5cf5: c3                          	ret
1400a5cf6: cc                          	int3
1400a5cf7: 48 8d 05 a2 7c 03 00        	lea	rax, [rip + 0x37ca2]    # 0x1400dd9a0
1400a5cfe: c3                          	ret
1400a5cff: cc                          	int3
1400a5d00: 48 8d 05 79 6a 03 00        	lea	rax, [rip + 0x36a79]    # 0x1400dc780
1400a5d07: c3                          	ret
1400a5d08: cc                          	int3
1400a5d09: 48 8d 05 80 75 03 00        	lea	rax, [rip + 0x37580]    # 0x1400dd290
1400a5d10: c3                          	ret
1400a5d11: cc                          	int3
1400a5d12: 48 8d 05 1f 76 03 00        	lea	rax, [rip + 0x3761f]    # 0x1400dd338
1400a5d19: c3                          	ret
1400a5d1a: cc                          	int3
1400a5d1b: 48 8d 05 ce 75 03 00        	lea	rax, [rip + 0x375ce]    # 0x1400dd2f0
1400a5d22: c3                          	ret
1400a5d23: cc                          	int3
1400a5d24: 48 8d 05 95 7c 03 00        	lea	rax, [rip + 0x37c95]    # 0x1400dd9c0
1400a5d2b: c3                          	ret
1400a5d2c: cc                          	int3
1400a5d2d: 48 8d 05 d4 6f 03 00        	lea	rax, [rip + 0x36fd4]    # 0x1400dcd08
1400a5d34: c3                          	ret
1400a5d35: cc                          	int3
1400a5d36: b8 a8 00 00 00              	mov	eax, 0xa8
1400a5d3b: 3b c8                       	cmp	ecx, eax
1400a5d3d: 0f 87 94 00 00 00           	ja	0x1400a5dd7 <.text+0xa4dd7>
1400a5d43: 0f 84 85 00 00 00           	je	0x1400a5dce <.text+0xa4dce>
1400a5d49: 81 e9 9d 00 00 00           	sub	ecx, 0x9d
1400a5d4f: 74 74                       	je	0x1400a5dc5 <.text+0xa4dc5>
1400a5d51: 83 e9 01                    	sub	ecx, 0x1
1400a5d54: 74 66                       	je	0x1400a5dbc <.text+0xa4dbc>
1400a5d56: 83 e9 01                    	sub	ecx, 0x1
1400a5d59: 74 58                       	je	0x1400a5db3 <.text+0xa4db3>
1400a5d5b: 83 e9 01                    	sub	ecx, 0x1
1400a5d5e: 74 4a                       	je	0x1400a5daa <.text+0xa4daa>
1400a5d60: 83 e9 01                    	sub	ecx, 0x1
1400a5d63: 74 3c                       	je	0x1400a5da1 <.text+0xa4da1>
1400a5d65: 83 e9 01                    	sub	ecx, 0x1
1400a5d68: 74 2e                       	je	0x1400a5d98 <.text+0xa4d98>
1400a5d6a: 83 e9 01                    	sub	ecx, 0x1
1400a5d6d: 74 20                       	je	0x1400a5d8f <.text+0xa4d8f>
1400a5d6f: 83 e9 03                    	sub	ecx, 0x3
1400a5d72: 74 12                       	je	0x1400a5d86 <.text+0xa4d86>
1400a5d74: 83 f9 01                    	cmp	ecx, 0x1
1400a5d77: 0f 85 04 0a 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5d7d: 48 8d 05 2c 6c 03 00        	lea	rax, [rip + 0x36c2c]    # 0x1400dc9b0
1400a5d84: c3                          	ret
1400a5d85: cc                          	int3
1400a5d86: 48 8d 05 0b 6c 03 00        	lea	rax, [rip + 0x36c0b]    # 0x1400dc998
1400a5d8d: c3                          	ret
1400a5d8e: cc                          	int3
1400a5d8f: 48 8d 05 a2 6b 03 00        	lea	rax, [rip + 0x36ba2]    # 0x1400dc938
1400a5d96: c3                          	ret
1400a5d97: cc                          	int3
1400a5d98: 48 8d 05 61 66 03 00        	lea	rax, [rip + 0x36661]    # 0x1400dc400
1400a5d9f: c3                          	ret
1400a5da0: cc                          	int3
1400a5da1: 48 8d 05 18 70 03 00        	lea	rax, [rip + 0x37018]    # 0x1400dcdc0
1400a5da8: c3                          	ret
1400a5da9: cc                          	int3
1400a5daa: 48 8d 05 8f 68 03 00        	lea	rax, [rip + 0x3688f]    # 0x1400dc640
1400a5db1: c3                          	ret
1400a5db2: cc                          	int3
1400a5db3: 48 8d 05 86 89 03 00        	lea	rax, [rip + 0x38986]    # 0x1400de740
1400a5dba: c3                          	ret
1400a5dbb: cc                          	int3
1400a5dbc: 48 8d 05 8d 8d 03 00        	lea	rax, [rip + 0x38d8d]    # 0x1400deb50
1400a5dc3: c3                          	ret
1400a5dc4: cc                          	int3
1400a5dc5: 48 8d 05 5c 6f 03 00        	lea	rax, [rip + 0x36f5c]    # 0x1400dcd28
1400a5dcc: c3                          	ret
1400a5dcd: cc                          	int3
1400a5dce: 48 8d 05 83 74 03 00        	lea	rax, [rip + 0x37483]    # 0x1400dd258
1400a5dd5: c3                          	ret
1400a5dd6: cc                          	int3
1400a5dd7: 81 e9 a9 00 00 00           	sub	ecx, 0xa9
1400a5ddd: 74 66                       	je	0x1400a5e45 <.text+0xa4e45>
1400a5ddf: 83 e9 01                    	sub	ecx, 0x1
1400a5de2: 74 58                       	je	0x1400a5e3c <.text+0xa4e3c>
1400a5de4: 83 e9 01                    	sub	ecx, 0x1
1400a5de7: 74 4a                       	je	0x1400a5e33 <.text+0xa4e33>
1400a5de9: 83 e9 01                    	sub	ecx, 0x1
1400a5dec: 74 3c                       	je	0x1400a5e2a <.text+0xa4e2a>
1400a5dee: 83 e9 01                    	sub	ecx, 0x1
1400a5df1: 74 2e                       	je	0x1400a5e21 <.text+0xa4e21>
1400a5df3: 83 e9 01                    	sub	ecx, 0x1
1400a5df6: 74 20                       	je	0x1400a5e18 <.text+0xa4e18>
1400a5df8: 83 e9 01                    	sub	ecx, 0x1
1400a5dfb: 74 12                       	je	0x1400a5e0f <.text+0xa4e0f>
1400a5dfd: 83 f9 01                    	cmp	ecx, 0x1
1400a5e00: 0f 85 7b 09 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5e06: 48 8d 05 3b 6f 03 00        	lea	rax, [rip + 0x36f3b]    # 0x1400dcd48
1400a5e0d: c3                          	ret
1400a5e0e: cc                          	int3
1400a5e0f: 48 8d 05 82 6f 03 00        	lea	rax, [rip + 0x36f82]    # 0x1400dcd98
1400a5e16: c3                          	ret
1400a5e17: cc                          	int3
1400a5e18: 48 8d 05 c9 82 03 00        	lea	rax, [rip + 0x382c9]    # 0x1400de0e8
1400a5e1f: c3                          	ret
1400a5e20: cc                          	int3
1400a5e21: 48 8d 05 08 67 03 00        	lea	rax, [rip + 0x36708]    # 0x1400dc530
1400a5e28: c3                          	ret
1400a5e29: cc                          	int3
1400a5e2a: 48 8d 05 07 82 03 00        	lea	rax, [rip + 0x38207]    # 0x1400de038
1400a5e31: c3                          	ret
1400a5e32: cc                          	int3
1400a5e33: 48 8d 05 86 68 03 00        	lea	rax, [rip + 0x36886]    # 0x1400dc6c0
1400a5e3a: c3                          	ret
1400a5e3b: cc                          	int3
1400a5e3c: 48 8d 05 45 81 03 00        	lea	rax, [rip + 0x38145]    # 0x1400ddf88
1400a5e43: c3                          	ret
1400a5e44: cc                          	int3
1400a5e45: 48 8d 05 34 64 03 00        	lea	rax, [rip + 0x36434]    # 0x1400dc280
1400a5e4c: c3                          	ret
1400a5e4d: cc                          	int3
1400a5e4e: 48 8d 05 f3 72 03 00        	lea	rax, [rip + 0x372f3]    # 0x1400dd148
1400a5e55: c3                          	ret
1400a5e56: cc                          	int3
1400a5e57: b8 0d 01 00 00              	mov	eax, 0x10d
1400a5e5c: 3b c8                       	cmp	ecx, eax
1400a5e5e: 0f 87 ed 04 00 00           	ja	0x1400a6351 <.text+0xa5351>
1400a5e64: 0f 84 de 04 00 00           	je	0x1400a6348 <.text+0xa5348>
1400a5e6a: b8 e1 00 00 00              	mov	eax, 0xe1
1400a5e6f: 3b c8                       	cmp	ecx, eax
1400a5e71: 0f 87 77 02 00 00           	ja	0x1400a60ee <.text+0xa50ee>
1400a5e77: 0f 84 68 02 00 00           	je	0x1400a60e5 <.text+0xa50e5>
1400a5e7d: b8 ca 00 00 00              	mov	eax, 0xca
1400a5e82: 3b c8                       	cmp	ecx, eax
1400a5e84: 0f 87 35 01 00 00           	ja	0x1400a5fbf <.text+0xa4fbf>
1400a5e8a: 0f 84 26 01 00 00           	je	0x1400a5fb6 <.text+0xa4fb6>
1400a5e90: b8 bc 00 00 00              	mov	eax, 0xbc
1400a5e95: 3b c8                       	cmp	ecx, eax
1400a5e97: 0f 87 94 00 00 00           	ja	0x1400a5f31 <.text+0xa4f31>
1400a5e9d: 0f 84 85 00 00 00           	je	0x1400a5f28 <.text+0xa4f28>
1400a5ea3: 81 e9 b2 00 00 00           	sub	ecx, 0xb2
1400a5ea9: 74 74                       	je	0x1400a5f1f <.text+0xa4f1f>
1400a5eab: 83 e9 01                    	sub	ecx, 0x1
1400a5eae: 74 66                       	je	0x1400a5f16 <.text+0xa4f16>
1400a5eb0: 83 e9 01                    	sub	ecx, 0x1
1400a5eb3: 74 58                       	je	0x1400a5f0d <.text+0xa4f0d>
1400a5eb5: 83 e9 02                    	sub	ecx, 0x2
1400a5eb8: 74 4a                       	je	0x1400a5f04 <.text+0xa4f04>
1400a5eba: 83 e9 01                    	sub	ecx, 0x1
1400a5ebd: 74 3c                       	je	0x1400a5efb <.text+0xa4efb>
1400a5ebf: 83 e9 01                    	sub	ecx, 0x1
1400a5ec2: 74 2e                       	je	0x1400a5ef2 <.text+0xa4ef2>
1400a5ec4: 83 e9 01                    	sub	ecx, 0x1
1400a5ec7: 74 20                       	je	0x1400a5ee9 <.text+0xa4ee9>
1400a5ec9: 83 e9 01                    	sub	ecx, 0x1
1400a5ecc: 74 12                       	je	0x1400a5ee0 <.text+0xa4ee0>
1400a5ece: 83 f9 01                    	cmp	ecx, 0x1
1400a5ed1: 0f 85 aa 08 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5ed7: 48 8d 05 8a 74 03 00        	lea	rax, [rip + 0x3748a]    # 0x1400dd368
1400a5ede: c3                          	ret
1400a5edf: cc                          	int3
1400a5ee0: 48 8d 05 91 7e 03 00        	lea	rax, [rip + 0x37e91]    # 0x1400ddd78
1400a5ee7: c3                          	ret
1400a5ee8: cc                          	int3
1400a5ee9: 48 8d 05 60 86 03 00        	lea	rax, [rip + 0x38660]    # 0x1400de550
1400a5ef0: c3                          	ret
1400a5ef1: cc                          	int3
1400a5ef2: 48 8d 05 bf 6b 03 00        	lea	rax, [rip + 0x36bbf]    # 0x1400dcab8
1400a5ef9: c3                          	ret
1400a5efa: cc                          	int3
1400a5efb: 48 8d 05 4e 69 03 00        	lea	rax, [rip + 0x3694e]    # 0x1400dc850
1400a5f02: c3                          	ret
1400a5f03: cc                          	int3
1400a5f04: 48 8d 05 8d 72 03 00        	lea	rax, [rip + 0x3728d]    # 0x1400dd198
1400a5f0b: c3                          	ret
1400a5f0c: cc                          	int3
1400a5f0d: 48 8d 05 7c 6d 03 00        	lea	rax, [rip + 0x36d7c]    # 0x1400dcc90
1400a5f14: c3                          	ret
1400a5f15: cc                          	int3
1400a5f16: 48 8d 05 c3 6f 03 00        	lea	rax, [rip + 0x36fc3]    # 0x1400dcee0
1400a5f1d: c3                          	ret
1400a5f1e: cc                          	int3
1400a5f1f: 48 8d 05 4a 72 03 00        	lea	rax, [rip + 0x3724a]    # 0x1400dd170
1400a5f26: c3                          	ret
1400a5f27: cc                          	int3
1400a5f28: 48 8d 05 e9 6c 03 00        	lea	rax, [rip + 0x36ce9]    # 0x1400dcc18
1400a5f2f: c3                          	ret
1400a5f30: cc                          	int3
1400a5f31: 81 e9 bd 00 00 00           	sub	ecx, 0xbd
1400a5f37: 74 74                       	je	0x1400a5fad <.text+0xa4fad>
1400a5f39: 83 e9 01                    	sub	ecx, 0x1
1400a5f3c: 74 66                       	je	0x1400a5fa4 <.text+0xa4fa4>
1400a5f3e: 83 e9 01                    	sub	ecx, 0x1
1400a5f41: 74 58                       	je	0x1400a5f9b <.text+0xa4f9b>
1400a5f43: 83 e9 03                    	sub	ecx, 0x3
1400a5f46: 74 4a                       	je	0x1400a5f92 <.text+0xa4f92>
1400a5f48: 83 e9 01                    	sub	ecx, 0x1
1400a5f4b: 74 3c                       	je	0x1400a5f89 <.text+0xa4f89>
1400a5f4d: 83 e9 01                    	sub	ecx, 0x1
1400a5f50: 74 2e                       	je	0x1400a5f80 <.text+0xa4f80>
1400a5f52: 83 e9 01                    	sub	ecx, 0x1
1400a5f55: 74 20                       	je	0x1400a5f77 <.text+0xa4f77>
1400a5f57: 83 e9 01                    	sub	ecx, 0x1
1400a5f5a: 74 12                       	je	0x1400a5f6e <.text+0xa4f6e>
1400a5f5c: 83 f9 02                    	cmp	ecx, 0x2
1400a5f5f: 0f 85 1c 08 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a5f65: 48 8d 05 e4 86 03 00        	lea	rax, [rip + 0x386e4]    # 0x1400de650
1400a5f6c: c3                          	ret
1400a5f6d: cc                          	int3
1400a5f6e: 48 8d 05 33 7f 03 00        	lea	rax, [rip + 0x37f33]    # 0x1400ddea8
1400a5f75: c3                          	ret
1400a5f76: cc                          	int3
1400a5f77: 48 8d 05 22 64 03 00        	lea	rax, [rip + 0x36422]    # 0x1400dc3a0
1400a5f7e: c3                          	ret
1400a5f7f: cc                          	int3
1400a5f80: 48 8d 05 f1 63 03 00        	lea	rax, [rip + 0x363f1]    # 0x1400dc378
1400a5f87: c3                          	ret
1400a5f88: cc                          	int3
1400a5f89: 48 8d 05 58 87 03 00        	lea	rax, [rip + 0x38758]    # 0x1400de6e8
1400a5f90: c3                          	ret
1400a5f91: cc                          	int3
1400a5f92: 48 8d 05 6f 87 03 00        	lea	rax, [rip + 0x3876f]    # 0x1400de708
1400a5f99: c3                          	ret
1400a5f9a: cc                          	int3
1400a5f9b: 48 8d 05 f6 73 03 00        	lea	rax, [rip + 0x373f6]    # 0x1400dd398
1400a5fa2: c3                          	ret
1400a5fa3: cc                          	int3
1400a5fa4: 48 8d 05 1d 74 03 00        	lea	rax, [rip + 0x3741d]    # 0x1400dd3c8
1400a5fab: c3                          	ret
1400a5fac: cc                          	int3
1400a5fad: 48 8d 05 9c 73 03 00        	lea	rax, [rip + 0x3739c]    # 0x1400dd350
1400a5fb4: c3                          	ret
1400a5fb5: cc                          	int3
1400a5fb6: 48 8d 05 ab 6b 03 00        	lea	rax, [rip + 0x36bab]    # 0x1400dcb68
1400a5fbd: c3                          	ret
1400a5fbe: cc                          	int3
1400a5fbf: b8 d4 00 00 00              	mov	eax, 0xd4
1400a5fc4: 3b c8                       	cmp	ecx, eax
1400a5fc6: 0f 87 94 00 00 00           	ja	0x1400a6060 <.text+0xa5060>
1400a5fcc: 0f 84 85 00 00 00           	je	0x1400a6057 <.text+0xa5057>
1400a5fd2: 81 e9 cb 00 00 00           	sub	ecx, 0xcb
1400a5fd8: 74 74                       	je	0x1400a604e <.text+0xa504e>
1400a5fda: 83 e9 01                    	sub	ecx, 0x1
1400a5fdd: 74 66                       	je	0x1400a6045 <.text+0xa5045>
1400a5fdf: 83 e9 01                    	sub	ecx, 0x1
1400a5fe2: 74 58                       	je	0x1400a603c <.text+0xa503c>
1400a5fe4: 83 e9 01                    	sub	ecx, 0x1
1400a5fe7: 74 4a                       	je	0x1400a6033 <.text+0xa5033>
1400a5fe9: 83 e9 01                    	sub	ecx, 0x1
1400a5fec: 74 3c                       	je	0x1400a602a <.text+0xa502a>
1400a5fee: 83 e9 01                    	sub	ecx, 0x1
1400a5ff1: 74 2e                       	je	0x1400a6021 <.text+0xa5021>
1400a5ff3: 83 e9 01                    	sub	ecx, 0x1
1400a5ff6: 74 20                       	je	0x1400a6018 <.text+0xa5018>
1400a5ff8: 83 e9 01                    	sub	ecx, 0x1
1400a5ffb: 74 12                       	je	0x1400a600f <.text+0xa500f>
1400a5ffd: 83 f9 01                    	cmp	ecx, 0x1
1400a6000: 0f 85 7b 07 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a6006: 48 8d 05 0b 82 03 00        	lea	rax, [rip + 0x3820b]    # 0x1400de218
1400a600d: c3                          	ret
1400a600e: cc                          	int3
1400a600f: 48 8d 05 32 81 03 00        	lea	rax, [rip + 0x38132]    # 0x1400de148
1400a6016: c3                          	ret
1400a6017: cc                          	int3
1400a6018: 48 8d 05 f9 80 03 00        	lea	rax, [rip + 0x380f9]    # 0x1400de118
1400a601f: c3                          	ret
1400a6020: cc                          	int3
1400a6021: 48 8d 05 d0 81 03 00        	lea	rax, [rip + 0x381d0]    # 0x1400de1f8
1400a6028: c3                          	ret
1400a6029: cc                          	int3
1400a602a: 48 8d 05 a7 81 03 00        	lea	rax, [rip + 0x381a7]    # 0x1400de1d8
1400a6031: c3                          	ret
1400a6032: cc                          	int3
1400a6033: 48 8d 05 76 82 03 00        	lea	rax, [rip + 0x38276]    # 0x1400de2b0
1400a603a: c3                          	ret
1400a603b: cc                          	int3
1400a603c: 48 8d 05 4d 82 03 00        	lea	rax, [rip + 0x3824d]    # 0x1400de290
1400a6043: c3                          	ret
1400a6044: cc                          	int3
1400a6045: 48 8d 05 24 82 03 00        	lea	rax, [rip + 0x38224]    # 0x1400de270
1400a604c: c3                          	ret
1400a604d: cc                          	int3
1400a604e: 48 8d 05 f3 81 03 00        	lea	rax, [rip + 0x381f3]    # 0x1400de248
1400a6055: c3                          	ret
1400a6056: cc                          	int3
1400a6057: 48 8d 05 d2 81 03 00        	lea	rax, [rip + 0x381d2]    # 0x1400de230
1400a605e: c3                          	ret
1400a605f: cc                          	int3
1400a6060: 81 e9 d5 00 00 00           	sub	ecx, 0xd5
1400a6066: 74 74                       	je	0x1400a60dc <.text+0xa50dc>
1400a6068: 83 e9 03                    	sub	ecx, 0x3
1400a606b: 74 66                       	je	0x1400a60d3 <.text+0xa50d3>
1400a606d: 83 e9 01                    	sub	ecx, 0x1
1400a6070: 74 58                       	je	0x1400a60ca <.text+0xa50ca>
1400a6072: 83 e9 01                    	sub	ecx, 0x1
1400a6075: 74 4a                       	je	0x1400a60c1 <.text+0xa50c1>
1400a6077: 83 e9 01                    	sub	ecx, 0x1
1400a607a: 74 3c                       	je	0x1400a60b8 <.text+0xa50b8>
1400a607c: 83 e9 02                    	sub	ecx, 0x2
1400a607f: 74 2e                       	je	0x1400a60af <.text+0xa50af>
1400a6081: 83 e9 01                    	sub	ecx, 0x1
1400a6084: 74 20                       	je	0x1400a60a6 <.text+0xa50a6>
1400a6086: 83 e9 01                    	sub	ecx, 0x1
1400a6089: 74 12                       	je	0x1400a609d <.text+0xa509d>
1400a608b: 83 f9 01                    	cmp	ecx, 0x1
1400a608e: 0f 85 ed 06 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a6094: 48 8d 05 d5 73 03 00        	lea	rax, [rip + 0x373d5]    # 0x1400dd470
1400a609b: c3                          	ret
1400a609c: cc                          	int3
1400a609d: 48 8d 05 44 74 03 00        	lea	rax, [rip + 0x37444]    # 0x1400dd4e8
1400a60a4: c3                          	ret
1400a60a5: cc                          	int3
1400a60a6: 48 8d 05 fb 80 03 00        	lea	rax, [rip + 0x380fb]    # 0x1400de1a8
1400a60ad: c3                          	ret
1400a60ae: cc                          	int3
1400a60af: 48 8d 05 c2 80 03 00        	lea	rax, [rip + 0x380c2]    # 0x1400de178
1400a60b6: c3                          	ret
1400a60b7: cc                          	int3
1400a60b8: 48 8d 05 a9 8a 03 00        	lea	rax, [rip + 0x38aa9]    # 0x1400deb68
1400a60bf: c3                          	ret
1400a60c0: cc                          	int3
1400a60c1: 48 8d 05 60 8a 03 00        	lea	rax, [rip + 0x38a60]    # 0x1400deb28
1400a60c8: c3                          	ret
1400a60c9: cc                          	int3
1400a60ca: 48 8d 05 af 65 03 00        	lea	rax, [rip + 0x365af]    # 0x1400dc680
1400a60d1: c3                          	ret
1400a60d2: cc                          	int3
1400a60d3: 48 8d 05 d6 70 03 00        	lea	rax, [rip + 0x370d6]    # 0x1400dd1b0
1400a60da: c3                          	ret
1400a60db: cc                          	int3
1400a60dc: 48 8d 05 1d 70 03 00        	lea	rax, [rip + 0x3701d]    # 0x1400dd100
1400a60e3: c3                          	ret
1400a60e4: cc                          	int3
1400a60e5: 48 8d 05 4c 73 03 00        	lea	rax, [rip + 0x3734c]    # 0x1400dd438
1400a60ec: c3                          	ret
1400a60ed: cc                          	int3
1400a60ee: b8 f6 00 00 00              	mov	eax, 0xf6
1400a60f3: 3b c8                       	cmp	ecx, eax
1400a60f5: 0f 87 35 01 00 00           	ja	0x1400a6230 <.text+0xa5230>
1400a60fb: 0f 84 26 01 00 00           	je	0x1400a6227 <.text+0xa5227>
1400a6101: b8 ec 00 00 00              	mov	eax, 0xec
1400a6106: 3b c8                       	cmp	ecx, eax
1400a6108: 0f 87 94 00 00 00           	ja	0x1400a61a2 <.text+0xa51a2>
1400a610e: 0f 84 85 00 00 00           	je	0x1400a6199 <.text+0xa5199>
1400a6114: 81 e9 e2 00 00 00           	sub	ecx, 0xe2
1400a611a: 74 74                       	je	0x1400a6190 <.text+0xa5190>
1400a611c: 83 e9 01                    	sub	ecx, 0x1
1400a611f: 74 66                       	je	0x1400a6187 <.text+0xa5187>
1400a6121: 83 e9 01                    	sub	ecx, 0x1
1400a6124: 74 58                       	je	0x1400a617e <.text+0xa517e>
1400a6126: 83 e9 02                    	sub	ecx, 0x2
1400a6129: 74 4a                       	je	0x1400a6175 <.text+0xa5175>
1400a612b: 83 e9 01                    	sub	ecx, 0x1
1400a612e: 74 3c                       	je	0x1400a616c <.text+0xa516c>
1400a6130: 83 e9 01                    	sub	ecx, 0x1
1400a6133: 74 2e                       	je	0x1400a6163 <.text+0xa5163>
1400a6135: 83 e9 01                    	sub	ecx, 0x1
1400a6138: 74 20                       	je	0x1400a615a <.text+0xa515a>
1400a613a: 83 e9 01                    	sub	ecx, 0x1
1400a613d: 74 12                       	je	0x1400a6151 <.text+0xa5151>
1400a613f: 83 f9 01                    	cmp	ecx, 0x1
1400a6142: 0f 85 39 06 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a6148: 48 8d 05 59 7a 03 00        	lea	rax, [rip + 0x37a59]    # 0x1400ddba8
1400a614f: c3                          	ret
1400a6150: cc                          	int3
1400a6151: 48 8d 05 30 7a 03 00        	lea	rax, [rip + 0x37a30]    # 0x1400ddb88
1400a6158: c3                          	ret
1400a6159: cc                          	int3
1400a615a: 48 8d 05 2f 67 03 00        	lea	rax, [rip + 0x3672f]    # 0x1400dc890
1400a6161: c3                          	ret
1400a6162: cc                          	int3
1400a6163: 48 8d 05 36 61 03 00        	lea	rax, [rip + 0x36136]    # 0x1400dc2a0
1400a616a: c3                          	ret
1400a616b: cc                          	int3
1400a616c: 48 8d 05 9d 6c 03 00        	lea	rax, [rip + 0x36c9d]    # 0x1400dce10
1400a6173: c3                          	ret
1400a6174: cc                          	int3
1400a6175: 48 8d 05 74 6c 03 00        	lea	rax, [rip + 0x36c74]    # 0x1400dcdf0
1400a617c: c3                          	ret
1400a617d: cc                          	int3
1400a617e: 48 8d 05 6b 8a 03 00        	lea	rax, [rip + 0x38a6b]    # 0x1400debf0
1400a6185: c3                          	ret
1400a6186: cc                          	int3
1400a6187: 48 8d 05 22 8a 03 00        	lea	rax, [rip + 0x38a22]    # 0x1400debb0
1400a618e: c3                          	ret
1400a618f: cc                          	int3
1400a6190: 48 8d 05 71 72 03 00        	lea	rax, [rip + 0x37271]    # 0x1400dd408
1400a6197: c3                          	ret
1400a6198: cc                          	int3
1400a6199: 48 8d 05 18 79 03 00        	lea	rax, [rip + 0x37918]    # 0x1400ddab8
1400a61a0: c3                          	ret
1400a61a1: cc                          	int3
1400a61a2: 81 e9 ed 00 00 00           	sub	ecx, 0xed
1400a61a8: 74 74                       	je	0x1400a621e <.text+0xa521e>
1400a61aa: 83 e9 01                    	sub	ecx, 0x1
1400a61ad: 74 66                       	je	0x1400a6215 <.text+0xa5215>
1400a61af: 83 e9 01                    	sub	ecx, 0x1
1400a61b2: 74 58                       	je	0x1400a620c <.text+0xa520c>
1400a61b4: 83 e9 01                    	sub	ecx, 0x1
1400a61b7: 74 4a                       	je	0x1400a6203 <.text+0xa5203>
1400a61b9: 83 e9 01                    	sub	ecx, 0x1
1400a61bc: 74 3c                       	je	0x1400a61fa <.text+0xa51fa>
1400a61be: 83 e9 01                    	sub	ecx, 0x1
1400a61c1: 74 2e                       	je	0x1400a61f1 <.text+0xa51f1>
1400a61c3: 83 e9 01                    	sub	ecx, 0x1
1400a61c6: 74 20                       	je	0x1400a61e8 <.text+0xa51e8>
1400a61c8: 83 e9 01                    	sub	ecx, 0x1
1400a61cb: 74 12                       	je	0x1400a61df <.text+0xa51df>
1400a61cd: 83 f9 01                    	cmp	ecx, 0x1
1400a61d0: 0f 85 ab 05 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a61d6: 48 8d 05 6b 82 03 00        	lea	rax, [rip + 0x3826b]    # 0x1400de448
1400a61dd: c3                          	ret
1400a61de: cc                          	int3
1400a61df: 48 8d 05 2a 83 03 00        	lea	rax, [rip + 0x3832a]    # 0x1400de510
1400a61e6: c3                          	ret
1400a61e7: cc                          	int3
1400a61e8: 48 8d 05 69 73 03 00        	lea	rax, [rip + 0x37369]    # 0x1400dd558
1400a61ef: c3                          	ret
1400a61f0: cc                          	int3
1400a61f1: 48 8d 05 38 73 03 00        	lea	rax, [rip + 0x37338]    # 0x1400dd530
1400a61f8: c3                          	ret
1400a61f9: cc                          	int3
1400a61fa: 48 8d 05 d7 7c 03 00        	lea	rax, [rip + 0x37cd7]    # 0x1400dded8
1400a6201: c3                          	ret
1400a6202: cc                          	int3
1400a6203: 48 8d 05 ee 7c 03 00        	lea	rax, [rip + 0x37cee]    # 0x1400ddef8
1400a620a: c3                          	ret
1400a620b: cc                          	int3
1400a620c: 48 8d 05 05 71 03 00        	lea	rax, [rip + 0x37105]    # 0x1400dd318
1400a6213: c3                          	ret
1400a6214: cc                          	int3
1400a6215: 48 8d 05 bc 78 03 00        	lea	rax, [rip + 0x378bc]    # 0x1400ddad8
1400a621c: c3                          	ret
1400a621d: cc                          	int3
1400a621e: 48 8d 05 a3 60 03 00        	lea	rax, [rip + 0x360a3]    # 0x1400dc2c8
1400a6225: c3                          	ret
1400a6226: cc                          	int3
1400a6227: 48 8d 05 32 67 03 00        	lea	rax, [rip + 0x36732]    # 0x1400dc960
1400a622e: c3                          	ret
1400a622f: cc                          	int3
1400a6230: b8 01 01 00 00              	mov	eax, 0x101
1400a6235: 3b c8                       	cmp	ecx, eax
1400a6237: 0f 87 94 00 00 00           	ja	0x1400a62d1 <.text+0xa52d1>
1400a623d: 0f 84 85 00 00 00           	je	0x1400a62c8 <.text+0xa52c8>
1400a6243: 81 e9 f7 00 00 00           	sub	ecx, 0xf7
1400a6249: 74 74                       	je	0x1400a62bf <.text+0xa52bf>
1400a624b: 83 e9 02                    	sub	ecx, 0x2
1400a624e: 74 66                       	je	0x1400a62b6 <.text+0xa52b6>
1400a6250: 83 e9 01                    	sub	ecx, 0x1
1400a6253: 74 58                       	je	0x1400a62ad <.text+0xa52ad>
1400a6255: 83 e9 01                    	sub	ecx, 0x1
1400a6258: 74 4a                       	je	0x1400a62a4 <.text+0xa52a4>
1400a625a: 83 e9 01                    	sub	ecx, 0x1
1400a625d: 74 3c                       	je	0x1400a629b <.text+0xa529b>
1400a625f: 83 e9 01                    	sub	ecx, 0x1
1400a6262: 74 2e                       	je	0x1400a6292 <.text+0xa5292>
1400a6264: 83 e9 01                    	sub	ecx, 0x1
1400a6267: 74 20                       	je	0x1400a6289 <.text+0xa5289>
1400a6269: 83 e9 01                    	sub	ecx, 0x1
1400a626c: 74 12                       	je	0x1400a6280 <.text+0xa5280>
1400a626e: 83 f9 01                    	cmp	ecx, 0x1
1400a6271: 0f 85 0a 05 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a6277: 48 8d 05 b2 83 03 00        	lea	rax, [rip + 0x383b2]    # 0x1400de630
1400a627e: c3                          	ret
1400a627f: cc                          	int3
1400a6280: 48 8d 05 21 84 03 00        	lea	rax, [rip + 0x38421]    # 0x1400de6a8
1400a6287: c3                          	ret
1400a6288: cc                          	int3
1400a6289: 48 8d 05 20 73 03 00        	lea	rax, [rip + 0x37320]    # 0x1400dd5b0
1400a6290: c3                          	ret
1400a6291: cc                          	int3
1400a6292: 48 8d 05 e7 72 03 00        	lea	rax, [rip + 0x372e7]    # 0x1400dd580
1400a6299: c3                          	ret
1400a629a: cc                          	int3
1400a629b: 48 8d 05 86 79 03 00        	lea	rax, [rip + 0x37986]    # 0x1400ddc28
1400a62a2: c3                          	ret
1400a62a3: cc                          	int3
1400a62a4: 48 8d 05 bd 78 03 00        	lea	rax, [rip + 0x378bd]    # 0x1400ddb68
1400a62ab: c3                          	ret
1400a62ac: cc                          	int3
1400a62ad: 48 8d 05 bc 77 03 00        	lea	rax, [rip + 0x377bc]    # 0x1400dda70
1400a62b4: c3                          	ret
1400a62b5: cc                          	int3
1400a62b6: 48 8d 05 53 89 03 00        	lea	rax, [rip + 0x38953]    # 0x1400dec10
1400a62bd: c3                          	ret
1400a62be: cc                          	int3
1400a62bf: 48 8d 05 92 71 03 00        	lea	rax, [rip + 0x37192]    # 0x1400dd458
1400a62c6: c3                          	ret
1400a62c7: cc                          	int3
1400a62c8: 48 8d 05 91 83 03 00        	lea	rax, [rip + 0x38391]    # 0x1400de660
1400a62cf: c3                          	ret
1400a62d0: cc                          	int3
1400a62d1: 81 e9 02 01 00 00           	sub	ecx, 0x102
1400a62d7: 74 66                       	je	0x1400a633f <.text+0xa533f>
1400a62d9: 83 e9 01                    	sub	ecx, 0x1
1400a62dc: 74 58                       	je	0x1400a6336 <.text+0xa5336>
1400a62de: 83 e9 01                    	sub	ecx, 0x1
1400a62e1: 74 4a                       	je	0x1400a632d <.text+0xa532d>
1400a62e3: 83 e9 01                    	sub	ecx, 0x1
1400a62e6: 74 3c                       	je	0x1400a6324 <.text+0xa5324>
1400a62e8: 83 e9 01                    	sub	ecx, 0x1
1400a62eb: 74 2e                       	je	0x1400a631b <.text+0xa531b>
1400a62ed: 83 e9 01                    	sub	ecx, 0x1
1400a62f0: 74 20                       	je	0x1400a6312 <.text+0xa5312>
1400a62f2: 83 e9 04                    	sub	ecx, 0x4
1400a62f5: 74 12                       	je	0x1400a6309 <.text+0xa5309>
1400a62f7: 83 f9 01                    	cmp	ecx, 0x1
1400a62fa: 0f 85 81 04 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a6300: 48 8d 05 21 73 03 00        	lea	rax, [rip + 0x37321]    # 0x1400dd628
1400a6307: c3                          	ret
1400a6308: cc                          	int3
1400a6309: 48 8d 05 40 73 03 00        	lea	rax, [rip + 0x37340]    # 0x1400dd650
1400a6310: c3                          	ret
1400a6311: cc                          	int3
1400a6312: 48 8d 05 57 82 03 00        	lea	rax, [rip + 0x38257]    # 0x1400de570
1400a6319: c3                          	ret
1400a631a: cc                          	int3
1400a631b: 48 8d 05 56 84 03 00        	lea	rax, [rip + 0x38456]    # 0x1400de778
1400a6322: c3                          	ret
1400a6323: cc                          	int3
1400a6324: 48 8d 05 25 84 03 00        	lea	rax, [rip + 0x38425]    # 0x1400de750
1400a632b: c3                          	ret
1400a632c: cc                          	int3
1400a632d: 48 8d 05 fc 81 03 00        	lea	rax, [rip + 0x381fc]    # 0x1400de530
1400a6334: c3                          	ret
1400a6335: cc                          	int3
1400a6336: 48 8d 05 f3 64 03 00        	lea	rax, [rip + 0x364f3]    # 0x1400dc830
1400a633d: c3                          	ret
1400a633e: cc                          	int3
1400a633f: 48 8d 05 72 6d 03 00        	lea	rax, [rip + 0x36d72]    # 0x1400dd0b8
1400a6346: c3                          	ret
1400a6347: cc                          	int3
1400a6348: 48 8d 05 f1 72 03 00        	lea	rax, [rip + 0x372f1]    # 0x1400dd640
1400a634f: c3                          	ret
1400a6350: cc                          	int3
1400a6351: 81 c1 f2 fe ff ff           	add	ecx, 0xfffffef2
1400a6357: 83 f9 5e                    	cmp	ecx, 0x5e
1400a635a: 0f 87 21 04 00 00           	ja	0x1400a6781 <.text+0xa5781>
1400a6360: 48 8d 15 99 9c f5 ff        	lea	rdx, [rip - 0xa6367]    # 0x140000000
1400a6367: 8b 8c 8a f8 f2 0d 00        	mov	ecx, dword ptr [rdx + 4*rcx + 0xdf2f8]
1400a636e: 48 03 ca                    	add	rcx, rdx
1400a6371: ff e1                       	jmp	rcx
1400a6373: cc                          	int3
1400a6374: cc                          	int3
1400a6375: cc                          	int3
1400a6376: cc                          	int3
1400a6377: 48 8d 05 6a 5f 03 00        	lea	rax, [rip + 0x35f6a]    # 0x1400dc2e8
1400a637e: c3                          	ret
1400a637f: cc                          	int3
1400a6380: 48 8d 05 91 5f 03 00        	lea	rax, [rip + 0x35f91]    # 0x1400dc318
1400a6387: c3                          	ret
1400a6388: cc                          	int3
1400a6389: 48 8d 05 c0 5f 03 00        	lea	rax, [rip + 0x35fc0]    # 0x1400dc350
1400a6390: c3                          	ret
1400a6391: cc                          	int3
1400a6392: 48 8d 05 cf 63 03 00        	lea	rax, [rip + 0x363cf]    # 0x1400dc768
1400a6399: c3                          	ret
1400a639a: cc                          	int3
1400a639b: 48 8d 05 36 64 03 00        	lea	rax, [rip + 0x36436]    # 0x1400dc7d8
1400a63a2: c3                          	ret
1400a63a3: cc                          	int3
1400a63a4: 48 8d 05 e5 67 03 00        	lea	rax, [rip + 0x367e5]    # 0x1400dcb90
1400a63ab: c3                          	ret
1400a63ac: cc                          	int3
1400a63ad: 48 8d 05 f4 67 03 00        	lea	rax, [rip + 0x367f4]    # 0x1400dcba8
1400a63b4: c3                          	ret
1400a63b5: cc                          	int3
1400a63b6: 48 8d 05 23 6d 03 00        	lea	rax, [rip + 0x36d23]    # 0x1400dd0e0
1400a63bd: c3                          	ret
1400a63be: cc                          	int3
1400a63bf: 48 8d 05 62 6d 03 00        	lea	rax, [rip + 0x36d62]    # 0x1400dd128
1400a63c6: c3                          	ret
1400a63c7: cc                          	int3
1400a63c8: 48 8d 05 01 6e 03 00        	lea	rax, [rip + 0x36e01]    # 0x1400dd1d0
1400a63cf: c3                          	ret
1400a63d0: cc                          	int3
1400a63d1: 48 8d 05 18 6e 03 00        	lea	rax, [rip + 0x36e18]    # 0x1400dd1f0
1400a63d8: c3                          	ret
1400a63d9: cc                          	int3
1400a63da: 48 8d 05 af 70 03 00        	lea	rax, [rip + 0x370af]    # 0x1400dd490
1400a63e1: c3                          	ret
1400a63e2: cc                          	int3
1400a63e3: 48 8d 05 c6 70 03 00        	lea	rax, [rip + 0x370c6]    # 0x1400dd4b0
1400a63ea: c3                          	ret
1400a63eb: cc                          	int3
1400a63ec: 48 8d 05 dd 70 03 00        	lea	rax, [rip + 0x370dd]    # 0x1400dd4d0
1400a63f3: c3                          	ret
1400a63f4: cc                          	int3
1400a63f5: 48 8d 05 e4 71 03 00        	lea	rax, [rip + 0x371e4]    # 0x1400dd5e0
1400a63fc: c3                          	ret
1400a63fd: cc                          	int3
1400a63fe: 48 8d 05 f3 71 03 00        	lea	rax, [rip + 0x371f3]    # 0x1400dd5f8
1400a6405: c3                          	ret
1400a6406: cc                          	int3
1400a6407: 48 8d 05 52 72 03 00        	lea	rax, [rip + 0x37252]    # 0x1400dd660
1400a640e: c3                          	ret
1400a640f: cc                          	int3
1400a6410: 48 8d 05 69 72 03 00        	lea	rax, [rip + 0x37269]    # 0x1400dd680
1400a6417: c3                          	ret
1400a6418: cc                          	int3
1400a6419: 48 8d 05 80 72 03 00        	lea	rax, [rip + 0x37280]    # 0x1400dd6a0
1400a6420: c3                          	ret
1400a6421: cc                          	int3
1400a6422: 48 8d 05 97 72 03 00        	lea	rax, [rip + 0x37297]    # 0x1400dd6c0
1400a6429: c3                          	ret
1400a642a: cc                          	int3
1400a642b: 48 8d 05 a6 72 03 00        	lea	rax, [rip + 0x372a6]    # 0x1400dd6d8
1400a6432: c3                          	ret
1400a6433: cc                          	int3
1400a6434: 48 8d 05 bd 72 03 00        	lea	rax, [rip + 0x372bd]    # 0x1400dd6f8
1400a643b: c3                          	ret
1400a643c: cc                          	int3
1400a643d: 48 8d 05 d4 72 03 00        	lea	rax, [rip + 0x372d4]    # 0x1400dd718
1400a6444: c3                          	ret
1400a6445: cc                          	int3
1400a6446: 48 8d 05 eb 72 03 00        	lea	rax, [rip + 0x372eb]    # 0x1400dd738
1400a644d: c3                          	ret
1400a644e: cc                          	int3
1400a644f: 48 8d 05 02 73 03 00        	lea	rax, [rip + 0x37302]    # 0x1400dd758
1400a6456: c3                          	ret
1400a6457: cc                          	int3
1400a6458: 48 8d 05 21 73 03 00        	lea	rax, [rip + 0x37321]    # 0x1400dd780
1400a645f: c3                          	ret
1400a6460: cc                          	int3
1400a6461: 48 8d 05 40 73 03 00        	lea	rax, [rip + 0x37340]    # 0x1400dd7a8
1400a6468: c3                          	ret
1400a6469: cc                          	int3
1400a646a: 48 8d 05 5f 73 03 00        	lea	rax, [rip + 0x3735f]    # 0x1400dd7d0
1400a6471: c3                          	ret
1400a6472: cc                          	int3
1400a6473: 48 8d 05 7e 73 03 00        	lea	rax, [rip + 0x3737e]    # 0x1400dd7f8
1400a647a: c3                          	ret
1400a647b: cc                          	int3
1400a647c: 48 8d 05 d5 75 03 00        	lea	rax, [rip + 0x375d5]    # 0x1400dda58
1400a6483: c3                          	ret
1400a6484: cc                          	int3
1400a6485: 48 8d 05 fc 75 03 00        	lea	rax, [rip + 0x375fc]    # 0x1400dda88
1400a648c: c3                          	ret
1400a648d: cc                          	int3
1400a648e: 48 8d 05 0b 76 03 00        	lea	rax, [rip + 0x3760b]    # 0x1400ddaa0
1400a6495: c3                          	ret
1400a6496: cc                          	int3
1400a6497: 48 8d 05 5a 76 03 00        	lea	rax, [rip + 0x3765a]    # 0x1400ddaf8
1400a649e: c3                          	ret
1400a649f: cc                          	int3
1400a64a0: 48 8d 05 79 76 03 00        	lea	rax, [rip + 0x37679]    # 0x1400ddb20
1400a64a7: c3                          	ret
1400a64a8: cc                          	int3
1400a64a9: 48 8d 05 98 76 03 00        	lea	rax, [rip + 0x37698]    # 0x1400ddb48
1400a64b0: c3                          	ret
1400a64b1: cc                          	int3
1400a64b2: 48 8d 05 0f 77 03 00        	lea	rax, [rip + 0x3770f]    # 0x1400ddbc8
1400a64b9: c3                          	ret
1400a64ba: cc                          	int3
1400a64bb: 48 8d 05 26 77 03 00        	lea	rax, [rip + 0x37726]    # 0x1400ddbe8
1400a64c2: c3                          	ret
1400a64c3: cc                          	int3
1400a64c4: 48 8d 05 3d 77 03 00        	lea	rax, [rip + 0x3773d]    # 0x1400ddc08
1400a64cb: c3                          	ret
1400a64cc: cc                          	int3
1400a64cd: 48 8d 05 7c 77 03 00        	lea	rax, [rip + 0x3777c]    # 0x1400ddc50
1400a64d4: c3                          	ret
1400a64d5: cc                          	int3
1400a64d6: 48 8d 05 a3 77 03 00        	lea	rax, [rip + 0x377a3]    # 0x1400ddc80
1400a64dd: c3                          	ret
1400a64de: cc                          	int3
1400a64df: 48 8d 05 f2 77 03 00        	lea	rax, [rip + 0x377f2]    # 0x1400ddcd8
1400a64e6: c3                          	ret
1400a64e7: cc                          	int3
1400a64e8: 48 8d 05 a9 78 03 00        	lea	rax, [rip + 0x378a9]    # 0x1400ddd98
1400a64ef: c3                          	ret
1400a64f0: cc                          	int3
1400a64f1: 48 8d 05 28 7a 03 00        	lea	rax, [rip + 0x37a28]    # 0x1400ddf20
1400a64f8: c3                          	ret
1400a64f9: cc                          	int3
1400a64fa: 48 8d 05 df 7d 03 00        	lea	rax, [rip + 0x37ddf]    # 0x1400de2e0
1400a6501: c3                          	ret
1400a6502: cc                          	int3
1400a6503: 48 8d 05 7e 80 03 00        	lea	rax, [rip + 0x3807e]    # 0x1400de588
1400a650a: c3                          	ret
1400a650b: cc                          	int3
1400a650c: 48 8d 05 95 80 03 00        	lea	rax, [rip + 0x38095]    # 0x1400de5a8
1400a6513: c3                          	ret
1400a6514: cc                          	int3
1400a6515: 48 8d 05 a4 80 03 00        	lea	rax, [rip + 0x380a4]    # 0x1400de5c0
1400a651c: c3                          	ret
1400a651d: cc                          	int3
1400a651e: 48 8d 05 b3 80 03 00        	lea	rax, [rip + 0x380b3]    # 0x1400de5d8
1400a6525: c3                          	ret
1400a6526: cc                          	int3
1400a6527: 48 8d 05 ca 80 03 00        	lea	rax, [rip + 0x380ca]    # 0x1400de5f8
1400a652e: c3                          	ret
1400a652f: cc                          	int3
1400a6530: 48 8d 05 e1 80 03 00        	lea	rax, [rip + 0x380e1]    # 0x1400de618
1400a6537: c3                          	ret
1400a6538: cc                          	int3
1400a6539: 48 8d 05 e8 81 03 00        	lea	rax, [rip + 0x381e8]    # 0x1400de728
1400a6540: c3                          	ret
1400a6541: cc                          	int3
1400a6542: 48 8d 05 4f 82 03 00        	lea	rax, [rip + 0x3824f]    # 0x1400de798
1400a6549: c3                          	ret
1400a654a: cc                          	int3
1400a654b: 48 8d 05 96 82 03 00        	lea	rax, [rip + 0x38296]    # 0x1400de7e8
1400a6552: c3                          	ret
1400a6553: cc                          	int3
1400a6554: 48 8d 05 35 83 03 00        	lea	rax, [rip + 0x38335]    # 0x1400de890
1400a655b: c3                          	ret
1400a655c: cc                          	int3
1400a655d: 48 8d 05 44 83 03 00        	lea	rax, [rip + 0x38344]    # 0x1400de8a8
1400a6564: c3                          	ret
1400a6565: cc                          	int3
1400a6566: 48 8d 05 ab 83 03 00        	lea	rax, [rip + 0x383ab]    # 0x1400de918
1400a656d: c3                          	ret
1400a656e: cc                          	int3
1400a656f: 48 8d 05 22 84 03 00        	lea	rax, [rip + 0x38422]    # 0x1400de998
1400a6576: c3                          	ret
1400a6577: cc                          	int3
1400a6578: 48 8d 05 39 84 03 00        	lea	rax, [rip + 0x38439]    # 0x1400de9b8
1400a657f: c3                          	ret
1400a6580: cc                          	int3
1400a6581: 48 8d 05 50 84 03 00        	lea	rax, [rip + 0x38450]    # 0x1400de9d8
1400a6588: c3                          	ret
1400a6589: cc                          	int3
1400a658a: 48 8d 05 6f 84 03 00        	lea	rax, [rip + 0x3846f]    # 0x1400dea00
1400a6591: c3                          	ret
1400a6592: cc                          	int3
1400a6593: 48 8d 05 86 84 03 00        	lea	rax, [rip + 0x38486]    # 0x1400dea20
1400a659a: c3                          	ret
1400a659b: cc                          	int3
1400a659c: 48 8d 05 95 84 03 00        	lea	rax, [rip + 0x38495]    # 0x1400dea38
1400a65a3: c3                          	ret
1400a65a4: cc                          	int3
1400a65a5: 48 8d 05 a4 84 03 00        	lea	rax, [rip + 0x384a4]    # 0x1400dea50
1400a65ac: c3                          	ret
1400a65ad: cc                          	int3
1400a65ae: 48 8d 05 b3 84 03 00        	lea	rax, [rip + 0x384b3]    # 0x1400dea68
1400a65b5: c3                          	ret
1400a65b6: cc                          	int3
1400a65b7: 48 8d 05 c2 84 03 00        	lea	rax, [rip + 0x384c2]    # 0x1400dea80
1400a65be: c3                          	ret
1400a65bf: cc                          	int3
1400a65c0: 48 8d 05 31 85 03 00        	lea	rax, [rip + 0x38531]    # 0x1400deaf8
1400a65c7: c3                          	ret
1400a65c8: cc                          	int3
1400a65c9: 48 8d 05 60 86 03 00        	lea	rax, [rip + 0x38660]    # 0x1400dec30
1400a65d0: c3                          	ret
1400a65d1: cc                          	int3
1400a65d2: 48 8d 05 77 86 03 00        	lea	rax, [rip + 0x38677]    # 0x1400dec50
1400a65d9: c3                          	ret
1400a65da: cc                          	int3
1400a65db: 48 8d 05 8e 86 03 00        	lea	rax, [rip + 0x3868e]    # 0x1400dec70
1400a65e2: c3                          	ret
1400a65e3: cc                          	int3
1400a65e4: 48 8d 05 9d 86 03 00        	lea	rax, [rip + 0x3869d]    # 0x1400dec88
1400a65eb: c3                          	ret
1400a65ec: cc                          	int3
1400a65ed: 48 8d 05 bc 86 03 00        	lea	rax, [rip + 0x386bc]    # 0x1400decb0
1400a65f4: c3                          	ret
1400a65f5: cc                          	int3
1400a65f6: 48 8d 05 d3 86 03 00        	lea	rax, [rip + 0x386d3]    # 0x1400decd0
1400a65fd: c3                          	ret
1400a65fe: cc                          	int3
1400a65ff: 48 8d 05 da 86 03 00        	lea	rax, [rip + 0x386da]    # 0x1400dece0
1400a6606: c3                          	ret
1400a6607: cc                          	int3
1400a6608: 48 8d 05 e9 86 03 00        	lea	rax, [rip + 0x386e9]    # 0x1400decf8
1400a660f: c3                          	ret
1400a6610: cc                          	int3
1400a6611: 48 8d 05 f8 86 03 00        	lea	rax, [rip + 0x386f8]    # 0x1400ded10
1400a6618: c3                          	ret
1400a6619: cc                          	int3
1400a661a: 48 8d 05 17 87 03 00        	lea	rax, [rip + 0x38717]    # 0x1400ded38
1400a6621: c3                          	ret
1400a6622: cc                          	int3
1400a6623: 48 8d 05 2e 87 03 00        	lea	rax, [rip + 0x3872e]    # 0x1400ded58
1400a662a: c3                          	ret
1400a662b: cc                          	int3
1400a662c: 48 8d 05 ed 71 03 00        	lea	rax, [rip + 0x371ed]    # 0x1400dd820
1400a6633: c3                          	ret
1400a6634: cc                          	int3
1400a6635: b8 ee ff 00 00              	mov	eax, 0xffee
1400a663a: 3b c8                       	cmp	ecx, eax
1400a663c: 0f 87 cb 00 00 00           	ja	0x1400a670d <.text+0xa570d>
1400a6642: 0f 84 bc 00 00 00           	je	0x1400a6704 <.text+0xa5704>
1400a6648: b8 e8 ff 00 00              	mov	eax, 0xffe8
1400a664d: 3b c8                       	cmp	ecx, eax
1400a664f: 77 66                       	ja	0x1400a66b7 <.text+0xa56b7>
1400a6651: 74 5b                       	je	0x1400a66ae <.text+0xa56ae>
1400a6653: 81 e9 e2 ff 00 00           	sub	ecx, 0xffe2
1400a6659: 74 4a                       	je	0x1400a66a5 <.text+0xa56a5>
1400a665b: 83 e9 01                    	sub	ecx, 0x1
1400a665e: 74 3c                       	je	0x1400a669c <.text+0xa569c>
1400a6660: 83 e9 01                    	sub	ecx, 0x1
1400a6663: 74 2e                       	je	0x1400a6693 <.text+0xa5693>
1400a6665: 83 e9 01                    	sub	ecx, 0x1
1400a6668: 74 20                       	je	0x1400a668a <.text+0xa568a>
1400a666a: 83 e9 01                    	sub	ecx, 0x1
1400a666d: 74 12                       	je	0x1400a6681 <.text+0xa5681>
1400a666f: 83 f9 01                    	cmp	ecx, 0x1
1400a6672: 0f 85 09 01 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a6678: 48 8d 05 01 72 03 00        	lea	rax, [rip + 0x37201]    # 0x1400dd880
1400a667f: c3                          	ret
1400a6680: cc                          	int3
1400a6681: 48 8d 05 e8 71 03 00        	lea	rax, [rip + 0x371e8]    # 0x1400dd870
1400a6688: c3                          	ret
1400a6689: cc                          	int3
1400a668a: 48 8d 05 cf 71 03 00        	lea	rax, [rip + 0x371cf]    # 0x1400dd860
1400a6691: c3                          	ret
1400a6692: cc                          	int3
1400a6693: 48 8d 05 b6 71 03 00        	lea	rax, [rip + 0x371b6]    # 0x1400dd850
1400a669a: c3                          	ret
1400a669b: cc                          	int3
1400a669c: 48 8d 05 9d 71 03 00        	lea	rax, [rip + 0x3719d]    # 0x1400dd840
1400a66a3: c3                          	ret
1400a66a4: cc                          	int3
1400a66a5: 48 8d 05 84 71 03 00        	lea	rax, [rip + 0x37184]    # 0x1400dd830
1400a66ac: c3                          	ret
1400a66ad: cc                          	int3
1400a66ae: 48 8d 05 db 71 03 00        	lea	rax, [rip + 0x371db]    # 0x1400dd890
1400a66b5: c3                          	ret
1400a66b6: cc                          	int3
1400a66b7: 81 e9 e9 ff 00 00           	sub	ecx, 0xffe9
1400a66bd: 74 3c                       	je	0x1400a66fb <.text+0xa56fb>
1400a66bf: 83 e9 01                    	sub	ecx, 0x1
1400a66c2: 74 2e                       	je	0x1400a66f2 <.text+0xa56f2>
1400a66c4: 83 e9 01                    	sub	ecx, 0x1
1400a66c7: 74 20                       	je	0x1400a66e9 <.text+0xa56e9>
1400a66c9: 83 e9 01                    	sub	ecx, 0x1
1400a66cc: 74 12                       	je	0x1400a66e0 <.text+0xa56e0>
1400a66ce: 83 f9 01                    	cmp	ecx, 0x1
1400a66d1: 0f 85 aa 00 00 00           	jne	0x1400a6781 <.text+0xa5781>
1400a66d7: 48 8d 05 02 72 03 00        	lea	rax, [rip + 0x37202]    # 0x1400dd8e0
1400a66de: c3                          	ret
1400a66df: cc                          	int3
1400a66e0: 48 8d 05 e9 71 03 00        	lea	rax, [rip + 0x371e9]    # 0x1400dd8d0
1400a66e7: c3                          	ret
1400a66e8: cc                          	int3
1400a66e9: 48 8d 05 d0 71 03 00        	lea	rax, [rip + 0x371d0]    # 0x1400dd8c0
1400a66f0: c3                          	ret
1400a66f1: cc                          	int3
1400a66f2: 48 8d 05 b7 71 03 00        	lea	rax, [rip + 0x371b7]    # 0x1400dd8b0
1400a66f9: c3                          	ret
1400a66fa: cc                          	int3
1400a66fb: 48 8d 05 9e 71 03 00        	lea	rax, [rip + 0x3719e]    # 0x1400dd8a0
1400a6702: c3                          	ret
1400a6703: cc                          	int3
1400a6704: 48 8d 05 e5 71 03 00        	lea	rax, [rip + 0x371e5]    # 0x1400dd8f0
1400a670b: c3                          	ret
1400a670c: cc                          	int3
1400a670d: b8 f4 ff 00 00              	mov	eax, 0xfff4
1400a6712: 3b c8                       	cmp	ecx, eax
1400a6714: 77 54                       	ja	0x1400a676a <.text+0xa576a>
1400a6716: 74 49                       	je	0x1400a6761 <.text+0xa5761>
1400a6718: 81 e9 ef ff 00 00           	sub	ecx, 0xffef
1400a671e: 74 38                       	je	0x1400a6758 <.text+0xa5758>
1400a6720: 83 e9 01                    	sub	ecx, 0x1
1400a6723: 74 2a                       	je	0x1400a674f <.text+0xa574f>
1400a6725: 83 e9 01                    	sub	ecx, 0x1
1400a6728: 74 1c                       	je	0x1400a6746 <.text+0xa5746>
1400a672a: 83 e9 01                    	sub	ecx, 0x1
1400a672d: 74 0e                       	je	0x1400a673d <.text+0xa573d>
1400a672f: 83 f9 01                    	cmp	ecx, 0x1
1400a6732: 75 4d                       	jne	0x1400a6781 <.text+0xa5781>
1400a6734: 48 8d 05 05 72 03 00        	lea	rax, [rip + 0x37205]    # 0x1400dd940
1400a673b: c3                          	ret
1400a673c: cc                          	int3
1400a673d: 48 8d 05 ec 71 03 00        	lea	rax, [rip + 0x371ec]    # 0x1400dd930
1400a6744: c3                          	ret
1400a6745: cc                          	int3
1400a6746: 48 8d 05 d3 71 03 00        	lea	rax, [rip + 0x371d3]    # 0x1400dd920
1400a674d: c3                          	ret
1400a674e: cc                          	int3
1400a674f: 48 8d 05 ba 71 03 00        	lea	rax, [rip + 0x371ba]    # 0x1400dd910
1400a6756: c3                          	ret
1400a6757: cc                          	int3
1400a6758: 48 8d 05 a1 71 03 00        	lea	rax, [rip + 0x371a1]    # 0x1400dd900
1400a675f: c3                          	ret
1400a6760: cc                          	int3
1400a6761: 48 8d 05 e8 71 03 00        	lea	rax, [rip + 0x371e8]    # 0x1400dd950
1400a6768: c3                          	ret
1400a6769: cc                          	int3
1400a676a: 81 e9 f5 ff 00 00           	sub	ecx, 0xfff5
1400a6770: 74 33                       	je	0x1400a67a5 <.text+0xa57a5>
1400a6772: 83 e9 01                    	sub	ecx, 0x1
1400a6775: 74 25                       	je	0x1400a679c <.text+0xa579c>
1400a6777: 83 e9 01                    	sub	ecx, 0x1
1400a677a: 74 17                       	je	0x1400a6793 <.text+0xa5793>
1400a677c: 83 e9 01                    	sub	ecx, 0x1
1400a677f: 74 09                       	je	0x1400a678a <.text+0xa578a>
1400a6781: 48 8d 05 e8 85 03 00        	lea	rax, [rip + 0x385e8]    # 0x1400ded70
1400a6788: c3                          	ret
1400a6789: cc                          	int3
1400a678a: 48 8d 05 ff 71 03 00        	lea	rax, [rip + 0x371ff]    # 0x1400dd990
1400a6791: c3                          	ret
1400a6792: cc                          	int3
1400a6793: 48 8d 05 e6 71 03 00        	lea	rax, [rip + 0x371e6]    # 0x1400dd980
1400a679a: c3                          	ret
1400a679b: cc                          	int3
1400a679c: 48 8d 05 cd 71 03 00        	lea	rax, [rip + 0x371cd]    # 0x1400dd970
1400a67a3: c3                          	ret
1400a67a4: cc                          	int3
1400a67a5: 48 8d 05 b4 71 03 00        	lea	rax, [rip + 0x371b4]    # 0x1400dd960
1400a67ac: c3                          	ret
1400a67ad: cc                          	int3
1400a67ae: cc                          	int3
1400a67af: cc                          	int3
