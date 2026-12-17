
cabs/cab1/usbwifi_ndis650.sys:	file format coff-x86-64

Disassembly of section .text:

0000000140001000 <.text>:
14008d6a8:     	mov	rax, rsp
14008d6ab:     	mov	qword ptr [rax + 0x8], rbx
14008d6af:     	mov	qword ptr [rax + 0x10], rbp
14008d6b3:     	mov	qword ptr [rax + 0x18], rdi
14008d6b7:     	mov	qword ptr [rax + 0x20], r12
14008d6bb:     	push	r13
14008d6bd:     	push	r14
14008d6bf:     	push	r15
14008d6c1:     	sub	rsp, 0x20
14008d6c5:     	bt	qword ptr [rip + 0x6e982], 0x22 # 0x1400fc050
14008d6ce:     	mov	rbx, rdx
14008d6d1:     	mov	rdi, rcx
14008d6d4:     	mov	r15d, 0x4
14008d6da:     	jae	0x14008d6ff <.text+0x8c6ff>
14008d6dc:     	cmp	dword ptr [rip + 0x6e965], r15d # 0x1400fc048
14008d6e3:     	jb	0x14008d6ff <.text+0x8c6ff>
14008d6e5:     	lea	r8, [rip + 0x3f6c4]     # 0x1400ccdb0 <.text+0xcbdb0>
14008d6ec:     	lea	rdx, [rip + 0x1b35d]    # 0x1400a8a50 <.text+0xa7a50>
14008d6f3:     	lea	rcx, [rip + 0x390f6]    # 0x1400c67f0 <.text+0xc57f0>
14008d6fa:     	call	0x1400a7a71 <.text+0xa6a71>
14008d6ff:     	mov	rcx, rdi
14008d702:     	call	0x140086f44 <.text+0x85f44>
14008d707:     	mov	edx, 0x348
14008d70c:     	mov	rcx, rbx
14008d70f:     	call	0x14008ae6c <.text+0x89e6c>
14008d714:     	mov	r12d, 0x1
14008d71a:     	mov	dword ptr [rbx + 0x8], 0x800
14008d721:     	or	dword ptr [rbx], r12d
14008d724:     	lea	rdx, [rdi + 0x48868]
14008d72b:     	or	dword ptr [rbx + 0x4], r12d
14008d72f:     	lea	rcx, [rbx + 0x1e]
14008d733:     	mov	dword ptr [rbx + 0x14], 0x5dc
14008d73a:     	lea	ebp, [r12 + 0x1f]
14008d73f:     	lea	eax, [rbp - 0x18]
14008d742:     	mov	dword ptr [rbx + 0x18], ebp
14008d745:     	lea	r8d, [r12 + 0x5]
14008d74a:     	mov	word ptr [rbx + 0x1c], ax
14008d74e:     	call	0x14008a13c <.text+0x8913c>
14008d753:     	mov	dword ptr [rbx + 0x2c], 0x1010101
14008d75a:     	lea	r8d, [r12 + 0x15]
14008d75f:     	mov	dword ptr [rbx + 0x30], 0x1010101
14008d766:     	lea	rcx, [rip + 0x6e923]    # 0x1400fc090
14008d76d:     	mov	word ptr [rbx + 0x44], r12w
14008d772:     	lea	rdx, [rip + 0x6e9c7]    # 0x1400fc140
14008d779:     	mov	byte ptr [rbx + 0x4a], r12b
14008d77d:     	lea	r9d, [r12 + 0xc]
14008d782:     	mov	dword ptr [rbx + 0x50], 0x6
14008d789:     	lea	r11d, [r12 + 0x2]
14008d78e:     	xor	r14d, r14d
14008d791:     	mov	eax, 0xd2f0
14008d796:     	mov	dword ptr [rbx + 0x24], eax
14008d799:     	mov	r10d, 0xff
14008d79f:     	mov	dword ptr [rbx + 0x28], eax
14008d7a2:     	lea	rax, [rip + 0x6eafb]    # 0x1400fc2a4
14008d7a9:     	mov	qword ptr [rbx + 0x58], rax
14008d7ad:     	lea	rax, [rip + 0x6ea3c]    # 0x1400fc1f0
14008d7b4:     	mov	word ptr [rbx + 0x34], r14w
14008d7b9:     	mov	dword ptr [rbx + 0x40], r14d
14008d7bd:     	mov	byte ptr [rbx + 0x47], r14b
14008d7c1:     	or	dword ptr [rbx + 0x80], 0x7
14008d7c8:     	mov	qword ptr [rbx + 0xe0], rdx
14008d7cf:     	mov	qword ptr [rbx + 0xf8], rax
14008d7d6:     	mov	dword ptr [rbx + 0x84], r10d
14008d7dd:     	mov	dword ptr [rbx + 0x88], 0x8
14008d7e7:     	mov	dword ptr [rbx + 0x8c], r12d
14008d7ee:     	mov	dword ptr [rbx + 0x90], ebp
14008d7f4:     	mov	dword ptr [rbx + 0x94], ebp
14008d7fa:     	mov	dword ptr [rbx + 0x98], r15d
14008d801:     	mov	dword ptr [rbx + 0x9c], r9d
14008d808:     	mov	dword ptr [rbx + 0xa0], ebp
14008d80e:     	mov	dword ptr [rbx + 0xa4], 0x10100
14008d818:     	mov	word ptr [rbx + 0xa8], r14w
14008d820:     	mov	dword ptr [rbx + 0xac], 0xa
14008d82a:     	mov	word ptr [rbx + 0xb0], r14w
14008d832:     	mov	dword ptr [rbx + 0xc0], r8d
14008d839:     	mov	qword ptr [rbx + 0xc8], rcx
14008d840:     	mov	dword ptr [rbx + 0xd8], r8d
14008d847:     	mov	dword ptr [rbx + 0xf0], r11d
14008d84e:     	or	dword ptr [rbx], 0x2
14008d851:     	mov	qword ptr [rbx + 0x148], rdx
14008d858:     	lea	rdx, [rdi + 0x4886e]
14008d85f:     	mov	dword ptr [rbx + 0x108], r15d
14008d866:     	mov	dword ptr [rbx + 0x10c], r12d
14008d86d:     	mov	dword ptr [rbx + 0x110], ebp
14008d873:     	mov	dword ptr [rbx + 0x114], 0x80
14008d87d:     	mov	dword ptr [rbx + 0x118], r15d
14008d884:     	mov	dword ptr [rbx + 0x11c], r15d
14008d88b:     	mov	dword ptr [rbx + 0x120], r9d
14008d892:     	mov	byte ptr [rbx + 0x124], r14b
14008d899:     	mov	dword ptr [rbx + 0x128], r8d
