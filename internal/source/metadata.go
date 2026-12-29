package source

import "golang.org/x/net/bpf"

// Always account for every frame. Copy a larger prefix only for discovery
// datagrams and the start of a client hello or HTTP request. No payload log.
func monitorFilter(snap int, selective bool) []bpf.Instruction {
	// A 2 KiB ceiling with selective capture is the restricted nDPI mode.
	// Signature inspection always gets its requested length.
	dpi := selective && snap == 2048
	if snap != 96 && !dpi {
		return []bpf.Instruction{bpf.RetConstant{Val: uint32(snap)}}
	}
	var code []bpf.Instruction
	labels := map[string]int{}
	jumps := map[int]string{}
	mark := func(name string) { labels[name] = len(code) }
	emit := func(i bpf.Instruction) { code = append(code, i) }
	jump := func(test bpf.JumpTest, n uint32, name string) {
		jumps[len(code)] = name
		emit(bpf.JumpIf{Cond: test, Val: n})
	}
	load := func(off uint32, size int) { emit(bpf.LoadAbsolute{Off: off, Size: size}) }
	// Bounds are essential: an out-of-bounds BPF read would discard a frame.
	emit(bpf.LoadExtension{Num: bpf.ExtLen})
	if dpi {
		// Small exchanges include SSH banners, tunnel negotiation and STUN.
		// Avoid copying full-sized data records into the fixed kernel buffers.
		jump(bpf.JumpLessThan, 257, "names")
	}
	jump(bpf.JumpLessThan, 58, "header")
	load(12, 2)
	// Follow one VLAN header. A stacked or unrecognised tag still gets
	// the ordinary accounting prefix. Never read past a short IPv6 frame.
	jump(bpf.JumpEqual, 0x8100, "tagged")
	jump(bpf.JumpEqual, 0x88a8, "tagged")
	network := func(start uint32, ipv4 string) {
		jump(bpf.JumpEqual, 0x0800, ipv4)
		jump(bpf.JumpNotEqual, 0x86dd, "header")
		emit(bpf.LoadConstant{Dst: bpf.RegX, Val: start + 40})
		load(start+6, 1)
		jump(bpf.JumpEqual, 17, "udp")
		jump(bpf.JumpEqual, 6, "tcp")
		emit(bpf.RetConstant{Val: 96})
		mark(ipv4)
		load(start, 1)
		jump(bpf.JumpNotEqual, 0x45, "header")
		load(start+6, 2)
		jump(bpf.JumpBitsSet, 0x3fff, "header")
		emit(bpf.LoadConstant{Dst: bpf.RegX, Val: start + 20})
		load(start+9, 1)
		jump(bpf.JumpEqual, 6, "tcp")
		jump(bpf.JumpEqual, 17, "udp")
		emit(bpf.RetConstant{Val: 96})
	}
	network(14, "v4")
	mark("tagged")
	emit(bpf.LoadExtension{Num: bpf.ExtLen})
	jump(bpf.JumpLessThan, 62, "header")
	load(16, 2)
	network(18, "v4tag")
	mark("udp")
	for _, off := range []uint32{0, 2} {
		emit(bpf.LoadIndirect{Off: off, Size: 2})
		for _, port := range []uint32{53, 67, 68, 5353} {
			jump(bpf.JumpEqual, port, "names")
		}
	}
	if selective {
		// The last UDP load was the destination port. Restrict larger
		// copies to candidate client Initials, never bulk UDP/443 data.
		jump(bpf.JumpNotEqual, 443, "header")
		emit(bpf.LoadExtension{Num: bpf.ExtLen})
		jump(bpf.JumpLessThan, 1242, "header")
		emit(bpf.LoadIndirect{Off: 8, Size: 1})
		emit(bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xe0})
		jump(bpf.JumpEqual, 0xc0, "names")
	}
	emit(bpf.RetConstant{Val: 96})
	mark("tcp")
	emit(bpf.LoadIndirect{Size: 2})
	jump(bpf.JumpEqual, 53, "names")
	emit(bpf.LoadIndirect{Off: 2, Size: 2})
	jump(bpf.JumpEqual, 53, "names")
	if !dpi {
		jump(bpf.JumpEqual, 8443, "payload")
		jump(bpf.JumpEqual, 8080, "payload")
		jump(bpf.JumpEqual, 443, "payload")
		jump(bpf.JumpNotEqual, 80, "header")
	}
	mark("payload")
	emit(bpf.LoadExtension{Num: bpf.ExtLen})
	jump(bpf.JumpLessThan, 120, "header")
	emit(bpf.LoadIndirect{Off: 12, Size: 1})
	emit(bpf.ALUOpConstant{Op: bpf.ALUOpShiftRight, Val: 4})
	emit(bpf.ALUOpConstant{Op: bpf.ALUOpShiftLeft, Val: 2})
	emit(bpf.ALUOpX{Op: bpf.ALUOpAdd})
	emit(bpf.TAX{})
	emit(bpf.LoadIndirect{Size: 2})
	for _, prefix := range []uint32{0x1603, 0x4745, 0x504f, 0x4845, 0x5055, 0x5041, 0x4445, 0x4f50} {
		jump(bpf.JumpEqual, prefix, "names")
	}
	mark("header")
	emit(bpf.RetConstant{Val: 96})
	mark("names")
	emit(bpf.RetConstant{Val: 2048})
	for pos, name := range jumps {
		ins := code[pos].(bpf.JumpIf)
		ins.SkipTrue = uint8(labels[name] - pos - 1)
		code[pos] = ins
	}
	return code
}
