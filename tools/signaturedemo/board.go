package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"wirehound/internal/passive"
)

// Private synthetic fixture only. All records go straight into the in-memory
// test reader. The preview never opens a packet socket or sends a DHCP request.
func boardFrame(b *bytes.Buffer, frame []byte) {
	hdr := make([]byte, 26)
	binary.LittleEndian.PutUint32(hdr[16:], uint32(len(frame)))
	binary.LittleEndian.PutUint32(hdr[20:], uint32(len(frame)))
	binary.LittleEndian.PutUint16(hdr[24:], 26)
	b.Write(hdr)
	b.Write(frame)
	b.Write(make([]byte, (-b.Len())&7))
}

func leaseExample(b *bytes.Buffer, id byte, name string) {
	frame := make([]byte, 14+20+8+240+2+len(name)+1)
	copy(frame[6:12], []byte{2, 0, 0, 0, 1, id})
	frame[12] = 8
	ip := frame[14:]
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	copy(ip[12:], []byte{192, 168, 1, id, 192, 168, 1, 1})
	udp := ip[20:]
	udp[1], udp[3] = 68, 67
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	dhcp := udp[8:]
	dhcp[0], dhcp[1], dhcp[2] = 1, 1, 6
	copy(dhcp[28:], frame[6:12])
	copy(dhcp[236:], []byte{99, 130, 83, 99, 12, byte(len(name))})
	copy(dhcp[242:], name)
	dhcp[len(dhcp)-1] = 255
	boardFrame(b, frame)
}

// Presentation labels exist only in the synthetic demo, never in the collector.
type previewLabels struct{ passive.Directory }

func (d previewLabels) Enrich(l *passive.Labels, peer netip.Addr, title string) {
	d.Directory.Enrich(l, peer, title)
	switch peer.String() {
	case "198.51.100.7":
		l.Domain, l.Service, l.Category = "www.youtube.com", "YouTube", "Streaming"
	case "198.51.100.8":
		l.Domain, l.Service, l.Category = "storage.icloud.com", "iCloud", "Storage"
	}
}
