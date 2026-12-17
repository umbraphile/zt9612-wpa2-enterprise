
cabs/cab1/usbwifi_ndis650.sys:	file format coff-x86-64

Disassembly of section .text:

0000000140001000 <.text>:
140075b40:     	add	eax, 0x89ff3300
140075b45:     	movabs	al, byte ptr [0x2eff158d4834438a]
140075b4f:     	add	eax, dword ptr [rax]
140075b51:     	test	al, al
140075b53:     	lea	rcx, [rip + 0x50166]    # 0x1400c5cc0 <.text+0xc4cc0>
140075b5a:     	mov	r9d, edi
140075b5d:     	setne	byte ptr [rbp - 0x48]
140075b61:     	test	al, al
140075b63:     	setne	r9b
140075b67:     	call	0x1400a7a71 <.text+0xa6a71>
140075b6c:     	mov	edx, dword ptr [rbx + 0x3c]
140075b6f:     	lea	eax, [rdx - 0xfac01]
140075b75:     	test	eax, 0xfffffffb
140075b7a:     	je	0x140075cfe <.text+0x74cfe>
140075b80:     	mov	r15d, 0xfac04
140075b86:     	cmp	edx, r15d
140075b89:     	jne	0x140075c7a <.text+0x74c7a>
140075b8f:     	mov	eax, dword ptr [rbx + 0x38]
140075b92:     	test	eax, 0xfffffff3
140075b97:     	jne	0x140075cdb <.text+0x74cdb>
140075b9d:     	cmp	eax, 0xc
140075ba0:     	je	0x140075cdb <.text+0x74cdb>
140075ba6:     	lea	rcx, [rip + 0x50173]    # 0x1400c5d20 <.text+0xc4d20>
140075bad:     	call	0x1400a7a71 <.text+0xa6a71>
140075bb2:     	mov	eax, dword ptr [rbx + 0x40]
140075bb5:     	mov	dword ptr [rbp - 0x3c], eax
140075bb8:     	mov	eax, dword ptr [rbx + 0x38]
140075bbb:     	mov	dword ptr [rbp - 0x34], r15d
140075bbf:     	lea	r15d, [rdi + 0x1]
140075bc3:     	mov	dword ptr [rbp - 0x38], r15d
140075bc7:     	mov	byte ptr [rbp + 0x29], dil
140075bcb:     	test	eax, 0xfffffff7
140075bd0:     	je	0x140075bf7 <.text+0x74bf7>
140075bd2:     	cmp	eax, 0x4
140075bd5:     	jne	0x140075c20 <.text+0x74c20>
140075bd7:     	lea	rcx, [rip + 0x50162]    # 0x1400c5d40 <.text+0xc4d40>
140075bde:     	call	0x1400a7a71 <.text+0xa6a71>
140075be3:     	mov	dword ptr [rbp - 0x60], 0x4
140075bea:     	mov	dword ptr [rbp - 0x1c], 0xfac08
140075bf1:     	mov	dword ptr [rbp - 0x20], r15d
140075bf5:     	jmp	0x140075c0c <.text+0x74c0c>
140075bf7:     	mov	edi, 0xfac02
140075bfc:     	mov	dword ptr [rbp - 0x20], r15d
140075c00:     	mov	dword ptr [rbp - 0x1c], edi
140075c03:     	xor	edi, edi
140075c05:     	cmp	byte ptr [rsp + 0x50], dil
140075c0a:     	je	0x140075c12 <.text+0x74c12>
140075c0c:     	mov	dword ptr [rbp - 0x44], r15d
140075c10:     	jmp	0x140075c20 <.text+0x74c20>
140075c12:     	mov	al, byte ptr [rsp + 0x51]
140075c16:     	neg	al
140075c18:     	sbb	ecx, ecx
140075c1a:     	and	ecx, 0x2
140075c1d:     	mov	dword ptr [rbp - 0x44], ecx
140075c20:     	mov	eax, dword ptr [rbx + 0x154]
140075c26:     	test	eax, eax
140075c28:     	je	0x140075c37 <.text+0x74c37>
140075c2a:     	mov	qword ptr [rbp - 0x58], r14
140075c2e:     	mov	qword ptr [rbp - 0x50], rax
140075c32:     	jmp	0x140075d83 <.text+0x74d83>
140075c37:     	mov	eax, dword ptr [rbx + 0x38]
140075c3a:     	test	eax, 0xfffffff7
140075c3f:     	je	0x140075c62 <.text+0x74c62>
140075c41:     	cmp	eax, 0x4
140075c44:     	jne	0x140075d83 <.text+0x74d83>
140075c4a:     	lea	rax, [rip + 0x61877]    # 0x1400d74c8
140075c51:     	mov	qword ptr [rbp - 0x50], 0x1c
140075c59:     	mov	qword ptr [rbp - 0x58], rax
140075c5d:     	jmp	0x140075d83 <.text+0x74d83>
140075c62:     	lea	rax, [rip + 0x61847]    # 0x1400d74b0
140075c69:     	mov	qword ptr [rbp - 0x50], 0x16
140075c71:     	mov	qword ptr [rbp - 0x58], rax
140075c75:     	jmp	0x140075d83 <.text+0x74d83>
140075c7a:     	mov	edi, 0xfac02
140075c7f:     	cmp	edx, edi
140075c81:     	jne	0x140075cd9 <.text+0x74cd9>
140075c83:     	lea	rcx, [rip + 0x500f6]    # 0x1400c5d80 <.text+0xc4d80>
140075c8a:     	call	0x1400a7a71 <.text+0xa6a71>
140075c8f:     	and	dword ptr [rbp - 0x60], 0x0
140075c93:     	mov	eax, 0x1
140075c98:     	mov	dword ptr [rbp - 0x40], eax
140075c9b:     	mov	dword ptr [rbp - 0x38], eax
140075c9e:     	mov	dword ptr [rbp - 0x20], eax
140075ca1:     	mov	eax, dword ptr [rbx + 0x154]
140075ca7:     	mov	dword ptr [rbp - 0x3c], edi
140075caa:     	mov	dword ptr [rbp - 0x34], edi
140075cad:     	mov	dword ptr [rbp - 0x1c], edi
140075cb0:     	xor	edi, edi
140075cb2:     	mov	dword ptr [rbp - 0x44], edi
140075cb5:     	mov	byte ptr [rbp + 0x29], dil
140075cb9:     	test	eax, eax
140075cbb:     	jne	0x140075c2a <.text+0x74c2a>
140075cc1:     	lea	rax, [rip + 0x61820]    # 0x1400d74e8
140075cc8:     	mov	qword ptr [rbp - 0x50], 0x1a
140075cd0:     	mov	qword ptr [rbp - 0x58], rax
140075cd4:     	jmp	0x140075d83 <.text+0x74d83>
140075cd9:     	xor	edi, edi
140075cdb:     	lea	rcx, [rip + 0x500be]    # 0x1400c5da0 <.text+0xc4da0>
140075ce2:     	call	0x1400a7a71 <.text+0xa6a71>
140075ce7:     	mov	dword ptr [rbp - 0x38], edi
140075cea:     	mov	dword ptr [rbp - 0x20], edi
140075ced:     	mov	byte ptr [rbp - 0x48], dil
140075cf1:     	mov	qword ptr [rbp - 0x58], rdi
140075cf5:     	mov	qword ptr [rbp - 0x50], rdi
140075cf9:     	jmp	0x140075d83 <.text+0x74d83>
140075cfe:     	lea	rcx, [rip + 0x4ffdb]    # 0x1400c5ce0 <.text+0xc4ce0>
140075d05:     	call	0x1400a7a71 <.text+0xa6a71>
140075d0a:     	mov	eax, dword ptr [rbx + 0x40]
140075d0d:     	mov	dword ptr [rbp - 0x3c], eax
140075d10:     	mov	eax, dword ptr [rbx + 0x3c]
140075d13:     	mov	dword ptr [rbp - 0x34], eax
140075d16:     	mov	dword ptr [rbp - 0x38], 0x1
140075d1d:     	cmp	dword ptr [r15 + 0xd58], edi
140075d24:     	je	0x140075d83 <.text+0x74d83>
140075d26:     	mov	ecx, 0xd8
140075d2b:     	call	0x14008b2e8 <.text+0x8a2e8>
140075d30:     	mov	rsi, rax
140075d33:     	test	rax, rax
140075d36:     	je	0x140075d83 <.text+0x74d83>
140075d38:     	movsxd	rcx, dword ptr [r15 + 0xd5c]
140075d3f:     	lea	r8, [r15 + 0xd38]
140075d46:     	mov	dword ptr [rax + 0xd4], ecx
140075d4c:     	lea	rdx, [rcx + 4*rcx]
140075d50:     	mov	ecx, dword ptr [rbx + 0x3c]
140075d53:     	mov	dword ptr [rax + 8*rdx + 0x1c], ecx
140075d57:     	movsxd	rcx, dword ptr [rax + 0xd4]
140075d5e:     	lea	rdx, [rcx + 4*rcx]
140075d62:     	mov	qword ptr [rax + 8*rdx], r8
140075d66:     	movsxd	rax, dword ptr [rax + 0xd4]
140075d6d:     	lea	rcx, [rax + 4*rax]
140075d71:     	mov	eax, dword ptr [r15 + 0xd58]
140075d78:     	mov	dword ptr [rsi + 8*rcx + 0x10], eax
140075d7c:     	mov	dword ptr [rbp - 0x60], 0x8
140075d83:     	mov	rcx, qword ptr [r13 + 0x230]
140075d8a:     	add	rcx, 0x58
140075d8e:     	mov	rax, cr8
140075d92:     	xor	r9d, r9d
140075d95:     	xor	r8d, r8d
140075d98:     	xor	edx, edx
140075d9a:     	cmp	al, 0x2
140075d9c:     	jne	0x140075daf <.text+0x74daf>
140075d9e:     	lea	rax, [rsp + 0x60]
140075da3:     	mov	qword ptr [rsp + 0x60], rdi
140075da8:     	mov	qword ptr [rsp + 0x20], rax
140075dad:     	jmp	0x140075db4 <.text+0x74db4>
140075daf:     	mov	qword ptr [rsp + 0x20], rdi
140075db4:     	call	qword ptr [rip + 0x5d546] # 0x1400d3300
140075dba:     	mov	rax, qword ptr [rbp + 0x90]
140075dc1:     	lea	r8, [rsp + 0x70]
140075dc6:     	mov	qword ptr [rsp + 0x20], rax
140075dcb:     	mov	rdx, r13
140075dce:     	mov	rcx, r12
140075dd1:     	test	rsi, rsi
140075dd4:     	je	0x140075ddb <.text+0x74ddb>
140075dd6:     	mov	r9, rsi
140075dd9:     	jmp	0x140075dde <.text+0x74dde>
140075ddb:     	xor	r9d, r9d
140075dde:     	call	0x1400843e8 <.text+0x833e8>
140075de3:     	mov	ebx, eax
140075de5:     	test	eax, eax
140075de7:     	je	0x140075e13 <.text+0x74e13>
140075de9:     	test	rsi, rsi
140075dec:     	je	0x140075df6 <.text+0x74df6>
140075dee:     	mov	rcx, rsi
140075df1:     	call	0x14008b2c8 <.text+0x8a2c8>
140075df6:     	mov	r9d, ebx
140075df9:     	lea	r8, [rip + 0x4fe40]     # 0x1400c5c40 <.text+0xc4c40>
140075e00:     	lea	rdx, [rip + 0x32c49]    # 0x1400a8a50 <.text+0xa7a50>
140075e07:     	lea	rcx, [rip + 0x4ffc2]    # 0x1400c5dd0 <.text+0xc4dd0>
140075e0e:     	call	0x1400a7a71 <.text+0xa6a71>
140075e13:     	mov	rcx, qword ptr [r13 + 0x230]
140075e1a:     	xor	edx, edx
140075e1c:     	add	rcx, 0x58
140075e20:     	call	qword ptr [rip + 0x5d4e2] # 0x1400d3308
140075e26:     	cmp	byte ptr [rip + 0x6e610], dil # 0x1400e443d
140075e2d:     	je	0x140075e49 <.text+0x74e49>
140075e2f:     	lea	r8, [rip + 0x4fe0a]     # 0x1400c5c40 <.text+0xc4c40>
140075e36:     	lea	rdx, [rip + 0x32c13]    # 0x1400a8a50 <.text+0xa7a50>
140075e3d:     	lea	rcx, [rip + 0x34efc]    # 0x1400aad40 <.text+0xa9d40>
