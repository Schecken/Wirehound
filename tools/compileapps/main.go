// Build a deterministic offline snapshot from a reviewed V2Fly archive.
package main

import (
	"io"
	"log"
	"os"
	"wirehound/internal/appdb"
)

func main() {
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, appdb.Limit+1))
	if e != nil {
		log.Fatal(e)
	}
	b, e := appdb.Compile(raw)
	if e != nil {
		log.Fatal(e)
	}
	if _, e = os.Stdout.Write(b); e != nil {
		log.Fatal(e)
	}
}
