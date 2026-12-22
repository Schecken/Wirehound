// Package testcapture produces synthetic documentation-address packets only.
package testcapture

import (
	"bytes"
	"encoding/binary"
)

func Classic(count int) []byte {
	var buf bytes.Buffer
	put := func(v ...uint32) {
		for _, n := range v {
			binary.Write(&buf, binary.LittleEndian, n)
		}
	}
	put(0xa1b2c3d4, 0x00040002, 0, 0, 65535, 1)
	for i := range count {
		device, peer := byte(20+i%3), byte(7+i%3)
		size := 48 + (i%3)*24
		if i%2 == 1 {
			size *= 3
		}
		data := make([]byte, 14+size)
		data[12] = 8
		ip := data[14:]
		ip[0] = 0x45
		ip[8] = 64
		ip[9] = 17
		binary.BigEndian.PutUint16(ip[2:], uint16(size))
		src, dst := []byte{192, 168, 1, device}, []byte{198, 51, 100, peer}
		sport, dport := uint16(50500), uint16(50501)
		if i%3 == 1 {
			ip[9] = 6
		}
		if i%2 == 1 {
			src, dst = dst, src
			sport, dport = dport, sport
		}
		copy(ip[12:], src)
		copy(ip[16:], dst)
		binary.BigEndian.PutUint16(ip[20:], sport)
		binary.BigEndian.PutUint16(ip[22:], dport)
		if ip[9] == 17 {
			binary.BigEndian.PutUint16(ip[24:], uint16(size-20))
		} else {
			ip[32] = 0x50
		}
		copy(ip[40:], "Wirehound synthetic frame")
		put(1767225600+uint32(i), 123456, uint32(len(data)), uint32(len(data)))
		buf.Write(data)
	}
	return buf.Bytes()
}
