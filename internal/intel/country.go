package intel

import (
	_ "embed"
	"net/netip"
)

// GeoLite2 Country, legacy IPv4 format, 2025-03-28. See GeoLite-LICENSE.
// Each trie node contains two little-endian 24-bit offsets.
//
//go:embed country.dat
var countryDB []byte

const codes = "--APEUADAEAFAGAIALAMCWAOAQARASATAUAWAZBABBBDBEBFBGBHBIBJBMBNBOBRBSBTBVBWBYBZCACCCDCFCGCHCICKCLCMCNCOCRCUCVCXCYCZDEDJDKDMDODZECEEEGEHERESETFIFJFKFMFOFRSXGAGBGDGEGFGHGIGLGMGNGPGQGRGSGTGUGWGYHKHMHNHRHTHUIDIEILINIOIQIRISITJMJOJPKEKGKHKIKMKNKPKRKWKYKZLALBLCLILKLRLSLTLULVLYMAMCMDMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZNANCNENFNGNINLNONPNRNUNZOMPAPEPFPGPHPKPLPMPNPRPSPTPWPYQARERORURWSASBSCSDSESGSHSISJSKSLSMSNSOSRSTSVSYSZTCTDTFTGTHTJTKTMTNTOTLTRTTTVTWTZUAUGUMUSUYUZVAVCVEVGVIVNVUWFWSYEYTRSZAZMMEZWA1A2O1AXGGIMJEBLMFBQSSO1"

func countryFor(ip netip.Addr) string {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return ""
	}
	node := 0
	for _, octet := range ip.As4() {
		for mask := byte(128); mask > 0; mask >>= 1 {
			i := node * 6
			if octet&mask != 0 {
				i += 3
			}
			if i+3 > len(countryDB) {
				return ""
			}
			node = int(countryDB[i]) | int(countryDB[i+1])<<8 | int(countryDB[i+2])<<16
			if node >= 0xffff00 {
				index := (node - 0xffff00) * 2
				if index+2 > len(codes) {
					return ""
				}
				code := codes[index : index+2]
				if code[0] < 'A' || code[1] < 'A' || code == "AP" || code == "EU" {
					return ""
				}
				return code
			}
		}
	}
	return ""
}

// PeerCountry applies the same embedded lookup to retained peer addresses.
func PeerCountry(ip netip.Addr) string { return countryFor(ip) }
