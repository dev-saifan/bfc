package main

import (
	"encoding/binary"
	"fmt"
	"os"
)

type Op struct {
	Kind  byte // '>', '<', '+', '-', '.', ',', '[', ']'
	Count int
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: bfc.exe <program.bf> [output.exe]")
		return
	}

	src, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Println("Read error:", err)
		return
	}

	outExe := "out.exe"
	if len(os.Args) >= 3 {
		outExe = os.Args[2]
	}

	ops := parse(string(src))
	machineCode, tapeLeaPos := emitX64(ops)
	peBytes := buildWin64PE(machineCode, tapeLeaPos)

	if err := os.WriteFile(outExe, peBytes, 0755); err != nil {
		fmt.Println("Write error:", err)
		return
	}

	fmt.Printf("Compiled %s -> %s (%d bytes, 0 dependencies!)\n", os.Args[1], outExe, len(peBytes))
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

// Memory layout inside .text (RVA = 4096):
//   0..39    : Import Directory Table (20B entry + 20B null)
//   40..79   : Import Lookup Table (ILT: 4 x 8B + 8B null)
//   80..119  : Import Address Table (IAT: 4 x 8B + 8B null)
//   120..127 : Scratchpad (120: bytes_rw [4B], 124: char_buf [1B])
//   128..    : x86-64 Machine Code Entry Point
func emitX64(ops []Op) ([]byte, int) {
	var code []byte
	emit := func(b ...byte) { code = append(code, b...) }
	emit32 := func(v uint32) {
		var buf [4]byte
		binary.LittleEndian.PutUint32(buf[:], v)
		code = append(code, buf[:]...)
	}

	const textRVA = 4096
	const codeOffset = 128
	const iatGetStdHandleRVA = textRVA + 80  // 4176
	const iatWriteFileRVA = textRVA + 88     // 4184
	const iatReadFileRVA = textRVA + 96      // 4192
	const iatExitProcessRVA = textRVA + 104  // 4200
	const ioBytesRWRVA = textRVA + 120       // 4216
	const ioCharBufRVA = textRVA + 124       // 4220

	curRVA := func() int32 {
		return int32(textRVA + codeOffset + len(code))
	}

	// sub rsp, 56 (aligns 16-byte stack + 32-byte shadow space + 5th arg)
	emit(72, 131, 236, 56)

	// r14 = GetStdHandle(-10) [stdin]
	emit(185, 246, 255, 255, 255)
	emit(255, 21)
	emit32(uint32(iatGetStdHandleRVA - (curRVA() + 4)))
	emit(73, 137, 198)

	// r15 = GetStdHandle(-11) [stdout]
	emit(185, 245, 255, 255, 255)
	emit(255, 21)
	emit32(uint32(iatGetStdHandleRVA - (curRVA() + 4)))
	emit(73, 137, 199)

	// Record exact offset of: lea rbx, [rip + bss_disp32]
	tapeLeaPos := len(code)
	emit(72, 141, 29, 0, 0, 0, 0)

	var loopStack []int

	for _, op := range ops {
		switch op.Kind {
		case '>':
			emit(72, 129, 195)
			emit32(uint32(op.Count))
		case '<':
			emit(72, 129, 235)
			emit32(uint32(op.Count))
		case '+':
			emit(128, 3, byte(op.Count))
		case '-':
			emit(128, 43, byte(op.Count))
		case '.':
			emit(76, 137, 249)                        // mov rcx, r15
			emit(72, 137, 218)                        // mov rdx, rbx
			emit(65, 184, 1, 0, 0, 0)                 // mov r8d, 1
			emit(76, 141, 13)                         // lea r9, [rip + ioBytesRWRVA]
			emit32(uint32(ioBytesRWRVA - (curRVA() + 4)))
			emit(72, 199, 68, 36, 32, 0, 0, 0, 0)     // mov qword ptr [rsp+32], 0
			emit(255, 21)                             // call [WriteFile]
			emit32(uint32(iatWriteFileRVA - (curRVA() + 4)))
		case ',':
			emit(198, 5)                              // mov byte ptr [rip + ioCharBufRVA], 0
			emit32(uint32(ioCharBufRVA - (curRVA() + 5)))
			emit(0)
			emit(76, 137, 241)                        // mov rcx, r14
			emit(72, 141, 21)                         // lea rdx, [rip + ioCharBufRVA]
			emit32(uint32(ioCharBufRVA - (curRVA() + 4)))
			emit(65, 184, 1, 0, 0, 0)                 // mov r8d, 1
			emit(76, 141, 13)                         // lea r9, [rip + ioBytesRWRVA]
			emit32(uint32(ioBytesRWRVA - (curRVA() + 4)))
			emit(72, 199, 68, 36, 32, 0, 0, 0, 0)     // mov qword ptr [rsp+32], 0
			emit(255, 21)                             // call [ReadFile]
			emit32(uint32(iatReadFileRVA - (curRVA() + 4)))
			emit(138, 5)                              // mov al, byte ptr [rip + ioCharBufRVA]
			emit32(uint32(ioCharBufRVA - (curRVA() + 4)))
			emit(136, 3)                              // mov byte ptr [rbx], al
		case '[':
			emit(128, 59, 0)                          // cmp byte ptr [rbx], 0
			emit(15, 132, 0, 0, 0, 0)                 // je rel32
			loopStack = append(loopStack, len(code))
		case ']':
			if len(loopStack) == 0 {
				panic("Unmatched ']' in Brainfuck source")
			}
			bodyStart := loopStack[len(loopStack)-1]
			loopStack = loopStack[:len(loopStack)-1]
			loopHeader := bodyStart - 9

			emit(233) // jmp rel32
			backDisp := int32(loopHeader - (len(code) + 4))
			emit32(uint32(backDisp))

			fwdDisp := int32(len(code) - bodyStart)
			binary.LittleEndian.PutUint32(code[bodyStart-4:bodyStart], uint32(fwdDisp))
		}
	}

	if len(loopStack) != 0 {
		panic("Unclosed '[' in Brainfuck source")
	}

	// ExitProcess(0)
	emit(49, 201) // xor ecx, ecx
	emit(255, 21) // call [ExitProcess]
	emit32(uint32(iatExitProcessRVA - (curRVA() + 4)))

	return code, tapeLeaPos
}

func buildWin64PE(code []byte, tapeLeaPos int) []byte {
	const fileAlign = 512
	const sectAlign = 4096
	const headersSize = 512
	const textRVA = 4096
	const codeOffset = 128
	const tapeSize = 32768 // Zero-initialized 32 KB tape in .bss

	// Build Hint/Name strings to place right after machine code
	var strBlob []byte
	addHintName := func(name string) uint32 {
		if len(strBlob)%2 != 0 {
			strBlob = append(strBlob, 0)
		}
		off := len(strBlob)
		strBlob = append(strBlob, 0, 0) // 2-byte hint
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

	// 1. DOS Header
	pe[0], pe[1] = 'M', 'Z'
	put32(60, 128)

	// 2. PE Signature + COFF Header
	copy(pe[128:], "PE\x00\x00")
	put16(132, 34404) // AMD64
	put16(134, 2)     // 2 sections (.text, .bss)
	put16(148, 240)   // OptionalHeader size
	put16(150, 34)    // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

	// 3. Optional Header PE32+
	put16(152, 523)                // PE32+ magic
	put32(168, textRVA+codeOffset) // AddressOfEntryPoint
	put32(172, textRVA)            // BaseOfCode
	put64(176, 5368709120)         // ImageBase (0x140000000)
	put32(184, sectAlign)          // SectionAlignment
	put32(188, fileAlign)          // FileAlignment
	put16(192, 6)                  // MajorOSVersion
	put16(200, 6)                  // MajorSubsystemVersion
	put32(208, imageSize)          // SizeOfImage
	put32(212, headersSize)        // SizeOfHeaders
	put16(220, 3)                  // Console Subsystem
	put64(224, 1048576)            // SizeOfStackReserve
	put64(232, 4096)               // SizeOfStackCommit
	put64(240, 1048576)            // SizeOfHeapReserve
	put64(248, 4096)               // SizeOfHeapCommit
	put32(260, 16)                 // NumberOfRvaAndSizes

	// Data Directories: [1] Import Table, [12] IAT
	put32(272, textRVA)
	put32(276, 40)
	put32(360, textRVA+80)
	put32(364, 40)

	// 4. Section Table
	copy(pe[392:], ".text")
	put32(400, rawTextLen)
	put32(404, textRVA)
	put32(408, fileTextLen)
	put32(412, headersSize)
	put32(428, 3758096416) // RWX Code

	copy(pe[432:], ".bss")
	put32(440, tapeSize)
	put32(444, bssRVA)
	put32(448, 0)
	put32(452, 0)
	put32(468, 3221225600) // RW Uninitialized

	// 5. Populate .text section at file offset 512
	t := headersSize
	strBaseRVA := uint32(textRVA + strStart)

	// Import Directory Table (t+0..39)
	put32(t+0, textRVA+40)             // OriginalFirstThunk (ILT)
	put32(t+12, strBaseRVA+dllNameOff) // Name ("KERNEL32.dll")
	put32(t+16, textRVA+80)            // FirstThunk (IAT)

	// Populate both ILT (t+40..79) and IAT (t+80..119)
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

	// Copy machine code & strings
	copy(pe[t+codeOffset:], code)
	copy(pe[t+strStart:], strBlob)

	// Patch lea rbx, [rip + bss_disp32] using exact dynamic offset
	leaRip := uint32(textRVA + codeOffset + tapeLeaPos + 7)
	put32(t+codeOffset+tapeLeaPos+3, bssRVA-leaRip)

	return pe
}
