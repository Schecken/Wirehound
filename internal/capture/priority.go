package capture

// OpeningPayload recognises short identifying prefixes without parsing or
// retaining content. It is a scheduling hint, never an application label.
func OpeningPayload(protocol, src, dst int, b []byte) bool {
	if src == 53 || dst == 53 {
		return protocol == 6 || protocol == 17
	}
	switch protocol {
	case 17:
		return dst == 443 && len(b) >= 13 && (b[8]&0xf0 == 0xc0 && b[12] == 1 || b[8]&0xf0 == 0xd0 && b[12] == 0xcf)
	case 6:
		if len(b) < 20 {
			return false
		}
		n := int(b[12]>>4) * 4
		if n < 20 || n+4 > len(b) {
			return false
		}
		b = b[n:]
		if b[0] == 22 && b[1] == 3 {
			return len(b) > 5 && b[5] == 1
		}
		switch string(b[:4]) {
		case "GET ", "POST", "HEAD", "PUT ", "PATC", "DELE", "OPTI", "CONN":
			return true
		}
	}
	return false
}
