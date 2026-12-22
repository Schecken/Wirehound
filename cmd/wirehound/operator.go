package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"wirehound/internal/intel"
)

func createPrivate(path string, data []byte) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(data)
	e = errors.Join(e, f.Sync(), f.Close())
	if e != nil {
		os.Remove(path)
	}
	return e
}

func readOperatorFile(path string, limit int64, secret bool) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || (secret && info.Mode().Perm()&0077 != 0) || info.Size() > limit {
		return nil, errors.New("check input size, file type and private key permissions")
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("input too large")
	}
	return b, e
}

func operator(cmd string, args []string, in io.Reader, out io.Writer) error {
	if cmd == "setup" && len(args) == 1 {
		scan := bufio.NewScanner(in)
		fmt.Fprintln(out, "Heavy monitor · loopback only · recording and delivery off. Enter LAN interface:")
		if !scan.Scan() {
			return errors.New("interface required")
		}
		iface := strings.TrimSpace(scan.Text())
		if !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$`).MatchString(iface) {
			return errors.New("invalid interface")
		}
		fmt.Fprintln(out, "Enter local network in CIDR notation:")
		if !scan.Scan() {
			return errors.New("network required")
		}
		p, e := netip.ParsePrefix(strings.TrimSpace(scan.Text()))
		if e != nil || p.Bits() == 0 || p.Masked() != p || p.Addr().Is4In6() {
			return errors.New("enter a network prefix without host bits")
		}
		fmt.Fprintf(out, "Save %s %s to %s? Type yes to confirm. This does not start capture.\n", iface, p, args[0])
		if !scan.Scan() || scan.Text() != "yes" {
			return errors.New("setup cancelled")
		}
		return createPrivate(args[0], []byte(iface+" "+p.String()+"\n"))
	}
	if cmd == "keygen" && len(args) == 1 {
		pub, key, e := ed25519.GenerateKey(nil)
		if e != nil {
			return e
		}
		if e = os.Mkdir(args[0], 0700); e != nil {
			return e
		}
		for name, b := range map[string][]byte{"private": key.Seed(), "public": pub} {
			if e = createPrivate(filepath.Join(args[0], name), []byte(hex.EncodeToString(b)+"\n")); e != nil {
				return e
			}
		}
		return createPrivate(filepath.Join(args[0], "updates.json"), []byte(fmt.Sprintf("{\"PublicKey\":\"%x\"}\n", pub)))
	}
	if (len(args) != 3 && !(cmd == "sign-directory" && len(args) > 3 && len(args) <= 35)) || (cmd != "sign" && cmd != "verify" && cmd != "sign-directory") {
		return errors.New("usage: setup LAN_FILE | keygen NEW_DIR | sign[-directory] PRIVATE INPUT NEW_OUTPUT | verify PUBLIC INPUT SIGNATURE")
	}
	raw, e := readOperatorFile(args[0], 128, cmd != "verify")
	if e != nil {
		return e
	}
	k, e := hex.DecodeString(strings.TrimSpace(string(raw)))
	if e != nil || len(k) != 32 {
		return errors.New("expected 32-byte hex key")
	}
	limit := int64(64 << 20)
	if cmd == "sign-directory" {
		limit = intel.Limit
	}
	data, e := readOperatorFile(args[1], limit, false)
	if e != nil {
		return e
	}
	digest := sha256.Sum256(data)
	message := append([]byte("Wirehound artifact SHA256 v1\x00"), digest[:]...)
	if cmd == "verify" {
		raw, e = readOperatorFile(args[2], 256, false)
		if e != nil {
			return e
		}
		sig, e := hex.DecodeString(strings.TrimSpace(string(raw)))
		if e != nil || !ed25519.Verify(k, message, sig) {
			return errors.New("signature mismatch")
		}
		fmt.Fprintln(out, "Verified", args[1])
		return nil
	}
	key := ed25519.NewKeyFromSeed(k)
	if cmd == "sign-directory" {
		if len(args) > 3 {
			var rules []string
			for _, path := range args[3:] {
				raw, err := readOperatorFile(path, 16384, false)
				if err != nil {
					return err
				}
				rules = append(rules, string(raw))
			}
			data, e = intel.AddRules(data, rules)
			if e != nil {
				return e
			}
		}
		pack, e := intel.Sign(data, key)
		if e != nil {
			return e
		}
		return createPrivate(args[2], pack)
	}
	return createPrivate(args[2], []byte(hex.EncodeToString(ed25519.Sign(key, message))+"\n"))
}
