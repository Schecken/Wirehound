package signature

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
)

type Manager struct {
	file    string
	home    []netip.Prefix
	current atomic.Pointer[Set]
	writing sync.Mutex
}

func (m *Manager) Active() *Set {
	if m == nil {
		return nil
	}
	return m.current.Load()
}
func (m *Manager) Status() string {
	n := m.Active().Count()
	if n == 0 {
		return "Inactive · no local rules"
	}
	return fmt.Sprintf("Active rules: %d · packet alerts only", n)
}
func Read(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil || len(raw) > MaxBytes {
		return nil, errors.New("could not read rules within 256 KiB")
	}
	return raw, nil
}
func Open(dir string, home []netip.Prefix) (*Manager, error) {
	m := &Manager{file: filepath.Join(dir, "wirehound.rules"), home: home}
	f, err := os.OpenFile(m.file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular rules file")
	}
	raw, err := Read(f)
	if err != nil {
		return nil, err
	}
	set, err := Compile(raw, home)
	if err != nil {
		return nil, err
	}
	m.current.Store(set)
	return m, nil
}
func (m *Manager) Replace(raw []byte) error {
	set, err := Compile(raw, m.home)
	if err != nil {
		return err
	}
	m.writing.Lock()
	defer m.writing.Unlock()
	tmp, err := os.CreateTemp(filepath.Dir(m.file), ".rules-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = io.Copy(tmp, bytes.NewReader(raw))
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), m.file); err != nil {
		return err
	}
	m.current.Store(set)
	return nil
}
func (m *Manager) Disable() error {
	m.writing.Lock()
	defer m.writing.Unlock()
	if err := os.Remove(m.file); err != nil && !os.IsNotExist(err) {
		return err
	}
	m.current.Store(nil)
	return nil
}

func (m *Manager) CurrentRules() ([]byte, error) {
	m.writing.Lock()
	defer m.writing.Unlock()
	f, e := os.OpenFile(m.file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return Read(f)
}
