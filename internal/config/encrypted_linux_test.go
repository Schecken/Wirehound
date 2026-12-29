package config

import "testing"

func TestLUKSDeviceIdentity(t *testing.T) {
	const id = "00112233445566778899aabbccddeeff"
	for _, uuid := range []string{"CRYPT-LUKS1-" + id + "-test", "CRYPT-LUKS2-" + id + "-volume-1"} {
		if !luksUUID.MatchString(uuid) {
			t.Fatal(uuid)
		}
	}
	for _, uuid := range []string{"", "LVM-" + id, "CRYPT-PLAIN-" + id + "-test", "CRYPT-LUKS2-label", "CRYPT-LUKS3-" + id + "-unknown", "prefix-CRYPT-LUKS2-" + id + "-a", "CRYPT-LUKS1-" + id + "-"} {
		if luksUUID.MatchString(uuid) {
			t.Fatal(uuid)
		}
	}
}
