// Offline workstation trainer. Input is a bounded, de-identified feature file.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"wirehound/internal/learn"
)

func main() {
	var samples []learn.Sample
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 256), 256)
	for n := 0; in.Scan(); n++ {
		f := strings.Split(in.Text(), "|")
		if n >= learn.Limit || len(f) != 8 {
			fmt.Fprintln(os.Stderr, "Invalid input or too many records")
			os.Exit(1)
		}
		t, err := strconv.ParseInt(f[0], 10, 64)
		p, e := strconv.Atoi(f[3])
		if err != nil || e != nil {
			fmt.Fprintln(os.Stderr, "Invalid time or port")
			os.Exit(1)
		}
		if f[7] == "1" {
			samples = append(samples, learn.Sample{Second: t, Shape: learn.Shape(f[1], f[2], p, f[4], f[5]), Category: f[6]})
		}
	}
	m := learn.Fit(samples)
	if in.Err() != nil || m == nil {
		fmt.Fprintln(os.Stderr, "Insufficient distinct reliable observations or invalid input")
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(m) != nil {
		os.Exit(1)
	}
}
