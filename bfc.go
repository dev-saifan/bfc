package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"runtime"
)

type Op struct {
	Kind  byte // '>', '<', '+', '-', '.', ',', '[', ']'
	Count int
}

const tapeSize = 32768 // Zero-initialized 32 KB tape

func main() {
	targetOS := flag.String("os", runtime.GOOS, "target OS: windows, linux, darwin")
	flag.Parse()

	args := flag.Args()
	if len(args) < 1 {
		fmt.Println("Usage: bfc [-os windows|linux|darwin] <program.bf> [output]")
		return
	}

	src, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Println("Read error:", err)
		return
	}

	var defaultExt string
	switch *targetOS {
	case "windows":
		defaultExt = ".exe"
	case "linux":
		defaultExt = ".elf"
	case "darwin":
		defaultExt = ".macho"
	default:
		fmt.Printf("Unsupported target OS %q (use windows, linux, or darwin)\n", *targetOS)
		return
	}

	outFile := "out" + defaultExt
	if len(args) >= 2 {
		outFile = args[1]
	}

	ops := parse(string(src))

	var bin []byte
	switch *targetOS {
	case "windows":
		code, tapeLeaPos := emitWin64X64(ops)
		bin = buildWin64PE(code, tapeLeaPos)
	case "linux":
		code, tapeLeaPos := emitUnixX64(ops, 0x02000000) // Linux syscalls: 0, 1, 60 (class = 0)
		bin = buildLinuxELF64(code, tapeLeaPos)
	case "darwin":
		code, tapeLeaPos := emitDarwinX64(ops)
		bin = buildMacOSMachO64(code, tapeLeaPos)
	}

	if err := os.WriteFile(outFile, bin, 0755); err != nil {
		fmt.Println("Write error:", err)
		return
	}

	fmt.Printf("Compiled %s -> %s (%s, %d bytes, 0 dependencies!)\n", args[0], outFile, *targetOS, len(bin))
}

func parse(code string) []Op {
	var ops []Op
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch c {
		case '+', '-', '>', '<':
			if len(ops) > 0 && ops[len(ops)-1].Kind == c {
				ops[len(ops)-1].Count++
			} else {
				ops = append(ops, Op{Kind: c, Count: 1})
			}
		case '.', ',', '[', ']':
			ops = append(ops, Op{Kind: c, Count: 1})
		}
	}
	return ops
}

// -----------------------------------------------------------------------------
// 1. WINDOWS x86-64 (PE32+)
// -----------------------------------------------------------------------------

func emitWin64X64(ops []Op) ([]byte, int) {
	var code []byte
	emit := func(b ...byte) { code = append(code, b...) }
	emit32 := func(v uint32) {
		var buf [4]byte
		binary.LittleEndian.PutUint32(buf[:], v)
		code = append(code, buf[:]...)
	}

	const textRVA = 4096
	const codeOffset = 128
	const iatGetStdHandleRVA = textRVA + 80
	const iatWriteFileRVA = textRVA + 88
	const iatReadFileRVA = textRVA + 96
	const iatExitProcessRVA = textRVA + 104
	const ioBytesRWRVA = textRVA + 120
	const ioCharBufRVA = textRVA + 124

	curRVA := func() int32 {
		return int32(textRVA + codeOffset + len(code))
	}

	// sub rsp, 56
	emit(0x48, 0x83, 0xec, 0x38)

	// r14 = GetStdHandle(-10) [stdin]
	emit(0xb9, 0xf6, 0xff, 0xff, 0xff)
	emit(0xff, 0x15)
	emit32(uint32(iatGetStdHandleRVA - (curRVA() + 4)))
	emit(0x49, 0x89, 0xc6)

	// r15 = GetStdHandle(-11) [stdout]
	emit(0xb9, 0xf5, 0xff, 0xff, 0xff)
	emit(0xff, 0x15)
	emit32(uint32(iatGetStdHandleRVA - (curRVA() + 4)))
	emit(0x49, 0x89, 0xc7)

	// lea rbx, [rip + bss_disp32]
	tapeLeaPos := len(code)
	emit(0x48, 0x8d, 0x1d, 0, 0, 0, 0)

	var loopStack []int
	for _, op := range ops {
		switch op.Kind {
		case '>':
			emit(0x48, 0x81, 0xc3)
			emit32(uint32(op.Count))
		case '<':
			emit(0x48, 0x81, 0xeb)
			emit32(uint32(op.Count))
		case '+':
			emit(0x80, 0x03, byte(op.Count))
		case '-':
			emit(0x80, 0x2b, byte(op.Count))
		case '.':
			emit(0x4c, 0x89, 0xf9)                        // mov rcx, r15
			emit(0x48, 0x89, 0xda)                        // mov rdx, rbx
			emit(0x41, 0xb8, 1, 0, 0, 0)                  // mov r8d, 1
			emit(0x4c, 0x8d, 0x0d)                        // lea r9, [rip + ioBytesRWRVA]
			emit32(uint32(ioBytesRWRVA - (curRVA() + 4)))
			emit(0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0) // mov qword ptr [rsp+32], 0
			emit(0xff, 0x15)                              // call [WriteFile]
			emit32(uint32(iatWriteFileRVA - (curRVA() + 4)))
		case ',':
			emit(0xc6, 0x05)                              // mov byte ptr [rip + ioCharBufRVA], 0
			emit32(uint32(ioCharBufRVA - (curRVA() + 5)))
			emit(0)
			emit(0x4c, 0x89, 0xf1)                        // mov rcx, r14
			emit(0x48, 0x8d, 0x15)                        // lea rdx, [rip + ioCharBufRVA]
			emit32(uint32(ioCharBufRVA - (curRVA() + 4)))
			emit(0x41, 0xb8, 1, 0, 0, 0)                  // mov r8d, 1
			emit(0x4c, 0x8d, 0x0d)                        // lea r9, [rip + ioBytesRWRVA]
			emit32(uint32(ioBytesRWRVA - (curRVA() + 4)))
			emit(0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0) // mov qword ptr [rsp+32], 0
			emit(0xff, 0x15)                              // call [ReadFile]
			emit32(uint32(iatReadFileRVA - (curRVA() + 4)))
			emit(0x8a, 0x05)                              // mov al, byte ptr [rip + ioCharBufRVA]
			emit32(uint32(ioCharBufRVA - (curRVA() + 4)))
			emit(0x88, 0x03)                              // mov byte ptr [rbx], al
		case '[':
			emit(0x80, 0x3b, 0)           // cmp byte ptr [rbx], 0
			emit(0x0f, 0x84, 0, 0, 0, 0)  // je rel32
			loopStack = append(loopStack, len(code))
		case ']':
			if len(loopStack) == 0 {
				panic("Unmatched ']' in Brainfuck source")
			}
			bodyStart := loopStack[len(loopStack)-1]
			loopStack = loopStack[:len(loopStack)-1]
			loopHeader := bodyStart - 9

			emit(0xe9) // jmp rel32
			emit32(uint32(int32(loopHeader - (len(code) + 4))))
			binary.LittleEndian.PutUint32(code[bodyStart-4:bodyStart], uint32(int32(len(code)-bodyStart)))
		}
	}
	if len(loopStack) != 0 {
		panic("Unclosed '[' in Brainfuck source")
	}

	// ExitProcess(0)
	emit(0x31, 0xc9) // xor ecx, ecx
	emit(0xff, 0x15) // call [ExitProcess]
	emit32(uint32(iatExitProcessRVA - (curRVA() + 4)))

	return code, tapeLeaPos
}

func buildWin64PE(code []byte, tapeLeaPos int) []byte {
	const fileAlign = 512
	const sectAlign = 4096
	const headersSize = 512
	const textRVA = 4096
	const codeOffset = 128

	var strBlob []byte
	addHintName := func(name string) uint32 {
		if len(strBlob)%2 != 0 {
			strBlob = append(strBlob, 0)
		}
		off := len(strBlob)
		strBlob = append(strBlob, 0, 0)
		strBlob = append(strBlob, name...)
		strBlob = append(strBlob, 0)
		return uint32(off)
	}

	hnGetStdHandle := addHintName("GetStdHandle")
	hnWriteFile := addHintName("WriteFile")
	hnReadFile := addHintName("ReadFile")
	hnExitProcess := addHintName("ExitProcess")
	dllNameOff := uint32(len(strBlob))
	strBlob = append(strBlob, "KERNEL32.dll\x00"...)

	strStart := codeOffset + len(code)
	if strStart%2 != 0 {
		strStart++
	}
	rawTextLen := uint32(strStart + len(strBlob))
	fileTextLen := ((rawTextLen + fileAlign - 1) / fileAlign) * fileAlign
	virtTextLen := ((rawTextLen + sectAlign - 1) / sectAlign) * sectAlign
	bssRVA := uint32(textRVA) + virtTextLen
	imageSize := bssRVA + tapeSize

	pe := make([]byte, headersSize+fileTextLen)
	put16 := func(off int, v uint16) { binary.LittleEndian.PutUint16(pe[off:], v) }
	put32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(pe[off:], v) }
	put64 := func(off int, v uint64) { binary.LittleEndian.PutUint64(pe[off:], v) }

	pe[0], pe[1] = 'M', 'Z'
	put32(60, 128)
	copy(pe[128:], "PE\x00\x00")
	put16(132, 0x8664) // AMD64
	put16(134, 2)      // 2 sections
	put16(148, 240)
	put16(150, 0x22)

	put16(152, 0x20b) // PE32+
	put32(168, textRVA+codeOffset)
	put32(172, textRVA)
	put64(176, 0x140000000)
	put32(184, sectAlign)
	put32(188, fileAlign)
	put16(192, 6)
	put16(200, 6)
	put32(208, imageSize)
	put32(212, headersSize)
	put16(220, 3)
	put64(224, 0x100000)
	put64(232, 0x1000)
	put64(240, 0x100000)
	put64(248, 0x1000)
	put32(260, 16)

	put32(272, textRVA)
	put32(276, 40)
	put32(360, textRVA+80)
	put32(364, 40)

	copy(pe[392:], ".text")
	put32(400, rawTextLen)
	put32(404, textRVA)
	put32(408, fileTextLen)
	put32(412, headersSize)
	put32(428, 0xe0000020)

	copy(pe[432:], ".bss")
	put32(440, tapeSize)
	put32(444, bssRVA)
	put32(468, 0xc0000080)

	t := headersSize
	strBaseRVA := uint32(textRVA + strStart)
	put32(t+0, textRVA+40)
	put32(t+12, strBaseRVA+dllNameOff)
	put32(t+16, textRVA+80)

	entries := [4]uint64{
		uint64(strBaseRVA + hnGetStdHandle),
		uint64(strBaseRVA + hnWriteFile),
		uint64(strBaseRVA + hnReadFile),
		uint64(strBaseRVA + hnExitProcess),
	}
	for i, val := range entries {
		put64(t+40+i*8, val)
		put64(t+80+i*8, val)
	}

	copy(pe[t+codeOffset:], code)
	copy(pe[t+strStart:], strBlob)

	leaRip := uint32(textRVA + codeOffset + tapeLeaPos + 7)
	put32(t+codeOffset+tapeLeaPos+3, bssRVA-leaRip)

	return pe
}

// -----------------------------------------------------------------------------
// 2. LINUX x86-64 (ELF64)
// -----------------------------------------------------------------------------

func emitUnixX64(ops []Op, _ uint32) ([]byte, int) {
	return emitSyscallX64(ops, 0, 1, 60)
}

func emitDarwinX64(ops []Op) ([]byte, int) {
	// macOS BSD syscall class = 0x2000000 (read=3, write=4, exit=1)
	return emitSyscallX64(ops, 0x2000003, 0x2000004, 0x2000001)
}

func emitSyscallX64(ops []Op, sysRead, sysWrite, sysExit uint32) ([]byte, int) {
	var code []byte
	emit := func(b ...byte) { code = append(code, b...) }
	emit32 := func(v uint32) {
		var buf [4]byte
		binary.LittleEndian.PutUint32(buf[:], v)
		code = append(code, buf[:]...)
	}

	// lea rbx, [rip + tape_disp32]
	tapeLeaPos := len(code)
	emit(0x48, 0x8d, 0x1d, 0, 0, 0, 0)

	var loopStack []int
	for _, op := range ops {
		switch op.Kind {
		case '>':
			emit(0x48, 0x81, 0xc3) // add rbx, imm32
			emit32(uint32(op.Count))
		case '<':
			emit(0x48, 0x81, 0xeb) // sub rbx, imm32
			emit32(uint32(op.Count))
		case '+':
			emit(0x80, 0x03, byte(op.Count)) // add byte ptr [rbx], imm8
		case '-':
			emit(0x80, 0x2b, byte(op.Count)) // sub byte ptr [rbx], imm8
		case '.':
			// write(1, rbx, 1)
			emit(0xb8)
			emit32(sysWrite)             // mov eax, sysWrite
			emit(0xbf, 1, 0, 0, 0)       // mov edi, 1 (stdout)
			emit(0x48, 0x89, 0xde)       // mov rsi, rbx
			emit(0xba, 1, 0, 0, 0)       // mov edx, 1
			emit(0x0f, 0x05)             // syscall
		case ',':
			// Zero cell first so EOF leaves 0 (matching Windows ReadFile behavior)
			emit(0xc6, 0x03, 0)          // mov byte ptr [rbx], 0
			// read(0, rbx, 1)
			emit(0xb8)
			emit32(sysRead)              // mov eax, sysRead
			emit(0x31, 0xff)             // xor edi, edi (stdin = 0)
			emit(0x48, 0x89, 0xde)       // mov rsi, rbx
			emit(0xba, 1, 0, 0, 0)       // mov edx, 1
			emit(0x0f, 0x05)             // syscall
		case '[':
			emit(0x80, 0x3b, 0)          // cmp byte ptr [rbx], 0
			emit(0x0f, 0x84, 0, 0, 0, 0) // je rel32
			loopStack = append(loopStack, len(code))
		case ']':
			if len(loopStack) == 0 {
				panic("Unmatched ']' in Brainfuck source")
			}
			bodyStart := loopStack[len(loopStack)-1]
			loopStack = loopStack[:len(loopStack)-1]
			loopHeader := bodyStart - 9

			emit(0xe9) // jmp rel32
			emit32(uint32(int32(loopHeader - (len(code) + 4))))
			binary.LittleEndian.PutUint32(code[bodyStart-4:bodyStart], uint32(int32(len(code)-bodyStart)))
		}
	}
	if len(loopStack) != 0 {
		panic("Unclosed '[' in Brainfuck source")
	}

	// exit(0)
	emit(0xb8)
	emit32(sysExit)  // mov eax, sysExit
	emit(0x31, 0xff) // xor edi, edi
	emit(0x0f, 0x05) // syscall

	return code, tapeLeaPos
}

func buildLinuxELF64(code []byte, tapeLeaPos int) []byte {
	const baseAddr uint64 = 0x400000
	const elfHdrSize = 64
	const phdrSize = 56
	const codeOffset = elfHdrSize + phdrSize // 120

	fileSize := uint64(codeOffset + len(code))
	// Align .bss start to 16 bytes
	bssOffset := (fileSize + 15) &^ 15
	memSize := bssOffset + tapeSize

	elf := make([]byte, fileSize)
	put16 := func(off int, v uint16) { binary.LittleEndian.PutUint16(elf[off:], v) }
	put32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(elf[off:], v) }
	put64 := func(off int, v uint64) { binary.LittleEndian.PutUint64(elf[off:], v) }

	// ELF64 Header (64 bytes)
	copy(elf[0:], "\x7fELF")
	elf[4] = 2 // 64-bit
	elf[5] = 1 // Little-endian
	elf[6] = 1 // ELF version
	put16(16, 2)                         // ET_EXEC
	put16(18, 0x3e)                      // EM_X86_64
	put32(20, 1)                         // EV_CURRENT
	put64(24, baseAddr+codeOffset)       // e_entry
	put64(32, elfHdrSize)                // e_phoff
	put16(52, elfHdrSize)                // e_ehsize
	put16(54, phdrSize)                  // e_phentsize
	put16(56, 1)                         // e_phnum

	// Single PT_LOAD Program Header (56 bytes) — RWX + BSS via memsz > filesz
	p := elfHdrSize
	put32(p+0, 1)          // PT_LOAD
	put32(p+4, 7)          // PF_R | PF_W | PF_X
	put64(p+8, 0)          // p_offset
	put64(p+16, baseAddr)  // p_vaddr
	put64(p+24, baseAddr)  // p_paddr
	put64(p+32, fileSize)  // p_filesz
	put64(p+40, memSize)   // p_memsz (zero-fills trailing bytes up to memSize)
	put64(p+48, 0x1000)    // p_align

	copy(elf[codeOffset:], code)

	// Patch lea rbx, [rip + tape_disp32]
	leaRip := uint64(codeOffset + tapeLeaPos + 7)
	put32(codeOffset+tapeLeaPos+3, uint32(bssOffset-leaRip))

	return elf
}

// -----------------------------------------------------------------------------
// 3. macOS x86-64 (Mach-O 64-bit)
// -----------------------------------------------------------------------------

func buildMacOSMachO64(code []byte, tapeLeaPos int) []byte {
	const pageAlign = 0x1000
	const textVMAddr uint64 = 0x100000000

	// Load commands:
	//   1. LC_SEGMENT_64 (__PAGEZERO) : 72 bytes
	//   2. LC_SEGMENT_64 (__TEXT)     : 72 + 80 (__text) = 152 bytes
	//   3. LC_SEGMENT_64 (__DATA)     : 72 + 80 (__bss)  = 152 bytes
	//   4. LC_UNIXTHREAD (x86_64)     : 184 bytes
	const machHdrSize = 32
	const sizeOfCmds = 72 + 152 + 152 + 184 // 560 bytes
	const codeOffset = machHdrSize + sizeOfCmds // 592 bytes

	rawTextSize := uint64(codeOffset + len(code))
	textSegSize := (rawTextSize + pageAlign - 1) &^ (pageAlign - 1)
	dataVMAddr := textVMAddr + textSegSize
	dataSegSize := uint64((tapeSize + pageAlign - 1) &^ (pageAlign - 1))

	macho := make([]byte, textSegSize)
	put32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(macho[off:], v) }
	put64 := func(off int, v uint64) { binary.LittleEndian.PutUint64(macho[off:], v) }

	// mach_header_64 (32 bytes)
	put32(0, 0xfeedfacf)   // MH_MAGIC_64
	put32(4, 0x01000007)   // CPU_TYPE_X86_64
	put32(8, 3)            // CPU_SUBTYPE_X86_64_ALL
	put32(12, 2)           // MH_EXECUTE
	put32(16, 4)           // ncmds
	put32(20, sizeOfCmds)  // sizeofcmds
	put32(24, 0x1)         // MH_NOUNDEFS

	off := machHdrSize

	// 1. LC_SEGMENT_64: __PAGEZERO
	put32(off+0, 0x19) // LC_SEGMENT_64
	put32(off+4, 72)
	copy(macho[off+8:], "__PAGEZERO")
	put64(off+32, textVMAddr) // vmsize = 4GB
	off += 72

	// 2. LC_SEGMENT_64: __TEXT + __text section
	put32(off+0, 0x19)
	put32(off+4, 152)
	copy(macho[off+8:], "__TEXT")
	put64(off+24, textVMAddr)  // vmaddr
	put64(off+32, textSegSize) // vmsize
	put64(off+40, 0)           // fileoff
	put64(off+48, textSegSize) // filesize
	put32(off+56, 7)           // maxprot = RWX
	put32(off+60, 5)           // initprot = RX
	put32(off+64, 1)           // nsects = 1
	off += 72

	// section_64: __text
	copy(macho[off+0:], "__text")
	copy(macho[off+16:], "__TEXT")
	put64(off+32, textVMAddr+codeOffset) // addr
	put64(off+40, uint64(len(code)))     // size
	put32(off+48, codeOffset)            // offset
	put32(off+52, 4)                     // align (2^4)
	put32(off+64, 0x80000400)            // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
	off += 80

	// 3. LC_SEGMENT_64: __DATA + __bss section (zero-fill, filesize = 0)
	put32(off+0, 0x19)
	put32(off+4, 152)
	copy(macho[off+8:], "__DATA")
	put64(off+24, dataVMAddr)  // vmaddr
	put64(off+32, dataSegSize) // vmsize
	put64(off+40, 0)           // fileoff
	put64(off+48, 0)           // filesize = 0 (zero-fill)
	put32(off+56, 3)           // maxprot = RW
	put32(off+60, 3)           // initprot = RW
	put32(off+64, 1)           // nsects = 1
	off += 72

	// section_64: __bss
	copy(macho[off+0:], "__bss")
	copy(macho[off+16:], "__DATA")
	put64(off+32, dataVMAddr) // addr
	put64(off+40, tapeSize)   // size
	put32(off+52, 4)          // align
	put32(off+64, 0x1)        // S_ZEROFILL
	off += 80

	// 4. LC_UNIXTHREAD (sets initial RIP without needing dyld)
	put32(off+0, 0x5)                    // LC_UNIXTHREAD
	put32(off+4, 184)                    // cmdsize
	put32(off+8, 4)                      // x86_THREAD_STATE64
	put32(off+12, 42)                    // x86_THREAD_STATE64_COUNT (42 * 4 = 168 bytes)
	// RIP is the 17th 64-bit register (index 16) in x86_thread_state64_t: offset 16 + 16*8 = 144
	put64(off+144, textVMAddr+codeOffset)

	copy(macho[codeOffset:], code)

	// Patch lea rbx, [rip + tape_disp32]
	leaRip := textVMAddr + codeOffset + uint64(tapeLeaPos+7)
	put32(codeOffset+tapeLeaPos+3, uint32(dataVMAddr-leaRip))

	return macho
}
