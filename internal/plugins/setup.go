package plugins

import (
	"os"
	"path/filepath"
	"strings"
)

// The installer leaves a pinned, inactive package on flash. A receipt in the
// data directory prevents restarts from undoing a user's removal. A fresh RAM
// volume gets a fresh install, never automatic consent to inspect traffic.
func (m *Manager) setup(name string) error {
	if !m.router || m.source == "" || (name != "ndpi" && name != "suricata") {
		return nil
	}
	receipt := filepath.Join(m.root, name+".setup")
	if _, err := os.Lstat(receipt); !os.IsNotExist(err) {
		return nil
	}
	marker, err := regular(filepath.Join(m.source, name+".whp.setup"), 65)
	if err != nil {
		return nil
	}
	pins, _, _ := manifest(name)
	digest := pin(pins, name+".whp")
	if digest == "" || strings.TrimSuffix(string(marker), "\n") != digest {
		return invalid
	}
	if _, err = os.Lstat(filepath.Join(m.root, name)); os.IsNotExist(err) {
		if _, e := os.Lstat(filepath.Join(m.root, name+".enabled")); !os.IsNotExist(e) {
			return invalid
		}
		if err = m.install(name, nil); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	f, err := os.OpenFile(receipt, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	return f.Close()
}
