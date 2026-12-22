// Generate a synthetic PCAP on standard output for local acceptance checks.
package main

import (
	"os"
	"wirehound/internal/testcapture"
)

func main() {
	if _, err := os.Stdout.Write(testcapture.Classic(24)); err != nil {
		panic(err)
	}
}
