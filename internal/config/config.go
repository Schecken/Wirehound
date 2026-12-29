package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/pelletier/go-toml/v2"

	"wirehound/internal/intel"
	"wirehound/internal/signature"
	"wirehound/profiles"
)

type Config struct {
	Profile string `toml:"profile"`
	Storage struct {
		RequireEncryption bool `toml:"require_encryption"`
	} `toml:"storage"`
	Server struct {
		Listen  string `toml:"listen"`
		Refresh int    `toml:"refresh_seconds"`
	} `toml:"server"`
	Limits struct {
		RSS     int `toml:"core_rss_target_mib"`
		Records int `toml:"queue_records"`
		MiB     int `toml:"queue_mib"`
		Jobs    int `toml:"decoder_jobs"`
	} `toml:"limits"`
	History struct {
		Metadata int `toml:"metadata_mib"`
		Hours    int `toml:"detail_hours"`
		Days     int `toml:"summary_days"`
		Alerts   int `toml:"alert_days"`
		Rollup   int `toml:"finest_rollup_minutes"`
	} `toml:"history"`
	Recording struct {
		Enabled bool `toml:"enabled"`
		Ring    int  `toml:"ring_mib"`
	} `toml:"recording"`
	Delivery struct {
		Enabled bool `toml:"enabled"`
	} `toml:"delivery"`
}

type Options struct {
	Profile, File, Listen, DataDir string
	RequireEncryptedStorage        bool
}
type Plugin struct {
	ID, Name, Version, Description, State string
	Installed, Enabled, Local             bool
}
type Settings struct {
	Notifier interface {
		Notification(string, time.Time) (bool, string)
	} `json:"-"`
	Plugins interface {
		List() []Plugin
		Change(string, string, io.Reader) error
	} `json:"-"`
	Heavy interface {
		Status() string
		Replace([]byte) error
		Disable() error
		Close()
	} `json:"-"`
	Directory        *intel.Catalog     `json:"-"`
	PacketRules      *signature.Manager `json:"-"`
	EVEPort          int                `json:"-"`
	EVEScope         string             `json:"-"`
	EVEStatus        func() string      `json:"-"`
	LocalNetworks    []netip.Prefix     `json:"-"`
	GuestPrefix      netip.Prefix       `json:"-"`
	MonitorInterface string             `json:"-"`
	ReceiverDataset  string             `json:"-"`
	AllowRingExport  bool
	Role             string
	Config
	DataDir string
	Origins map[string]string
}

func readConfig(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 65536 {
		return nil, errors.New("config must be a regular file of at most 64 KiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if len(data) > 65536 {
		return nil, errors.New("config exceeds 64 KiB")
	}
	return data, err
}

func origins(dst map[string]string, fields map[string]any, prefix, source string) {
	for k, v := range fields {
		if child, ok := v.(map[string]any); ok {
			origins(dst, child, prefix+k+".", source)
		} else {
			dst[prefix+k] = source
		}
	}
}

func Load(o Options) (s Settings, err error) {
	var overrides []byte
	var fields map[string]any
	if o.File != "" {
		overrides, err = readConfig(o.File)
		if err != nil {
			return s, err
		}
		if err = toml.Unmarshal(overrides, &fields); err != nil {
			return s, err
		}
	}
	name, explicit := fields["profile"].(string)
	if o.Profile != "" {
		if explicit && name != o.Profile {
			return s, errors.New("--profile conflicts with config profile")
		}
		name = o.Profile
	} else if !explicit {
		name = "lite"
	}
	switch name {
	case "lite", "medium", "heavy":
	default:
		return s, errors.New("profile must be lite, medium or heavy")
	}
	preset, err := profiles.Presets.ReadFile(name + ".toml")
	if err != nil {
		return s, err
	}
	var defaults map[string]any
	if err = toml.Unmarshal(preset, &defaults); err != nil {
		return s, err
	}
	s.Origins = map[string]string{}
	origins(s.Origins, defaults, "", "preset/"+name)
	supplied := map[string]string{}
	origins(supplied, fields, "", "config")
	for k := range supplied {
		if _, ok := s.Origins[k]; !ok {
			return s, fmt.Errorf("unknown setting %q", k)
		}
		s.Origins[k] = "config"
	}
	for _, data := range [][]byte{preset, overrides} {
		if err = toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&s.Config); err != nil {
			return s, err
		}
	}
	if o.Profile != "" {
		s.Origins["profile"] = "CLI"
	} else if !explicit {
		s.Origins["profile"] = "default"
	}
	if o.Listen != "" {
		s.Server.Listen = o.Listen
		s.Origins["server.listen"] = "CLI"
	}
	if o.RequireEncryptedStorage {
		s.Storage.RequireEncryption = true
		s.Origins["storage.require_encryption"] = "CLI"
	}
	s.DataDir = o.DataDir
	s.Origins["data_dir"] = "CLI"
	if s.DataDir == "" {
		base, e := os.UserConfigDir()
		if e != nil {
			return s, e
		}
		s.DataDir = filepath.Join(base, "wirehound")
		s.Origins["data_dir"] = "user default"
	}
	if err = s.validate(); err != nil {
		return s, err
	}
	s.DataDir, err = filepath.Abs(s.DataDir)
	if err != nil {
		return s, err
	}
	return s, s.CheckStorage(s.DataDir)
}

func (s Settings) validate() error {
	addr, err := netip.ParseAddrPort(s.Server.Listen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
		return errors.New("server.listen requires a loopback IP and port")
	}
	l, h := s.Limits, s.History
	for key, n := range map[string]int{"refresh_seconds": s.Server.Refresh, "core_rss_target_mib": l.RSS, "queue_records": l.Records, "queue_mib": l.MiB, "metadata_mib": h.Metadata, "detail_hours": h.Hours, "summary_days": h.Days, "alert_days": h.Alerts, "finest_rollup_minutes": h.Rollup} {
		if n < 1 || n > 1<<24 {
			return fmt.Errorf("%s must be between 1 and 16777216", key)
		}
	}
	if l.Jobs < 0 || l.Jobs > 64 || s.Recording.Ring < 0 || s.Recording.Ring > 1<<20 {
		return errors.New("decoder_jobs must be 0–64 and ring_mib nonnegative")
	}
	if l.MiB >= l.RSS {
		return errors.New("queue_mib must be smaller than core_rss_target_mib")
	}
	if h.Days > 106751 || h.Hours > 24*h.Days || 60%h.Rollup != 0 {
		return errors.New("summary must fit 106751 days, detail must fit summary history and rollup minutes must divide one hour")
	}
	if s.Recording.Enabled && s.Recording.Ring == 0 {
		return errors.New("recording requires a positive ring_mib")
	}
	if s.Delivery.Enabled {
		return errors.New("delivery is unavailable in offline mode")
	}
	for _, part := range strings.Split(s.DataDir, string(os.PathSeparator)) {
		if part == ".." {
			return errors.New("use a data directory without ..")
		}
	}
	return nil
}

// CheckDir walks existing components without creating files, including in doctor.
func CheckDir(dir string) error {
	if !filepath.IsAbs(dir) || dir == "/" {
		return errors.New("choose a dedicated data directory")
	}
	for path := dir; ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("expected directory without symlinks at %s", path)
		}
		if path == dir {
			if info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
				return errors.New("data directory must be user-owned and not writable by others")
			}
		}
		if path == "/" {
			break
		}
	}
	for p := dir; ; p = filepath.Dir(p) {
		info, err := os.Stat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0222 == 0 || syscall.Access(p, 3) != nil {
			return fmt.Errorf("data directory or parent %s is not writable", p)
		}
		return nil
	}
}

func (s Settings) Features() map[string]string {
	f := map[string]string{"offline": "available", "netflow_v9": "opt-in", "eve": "local import", "policy": "available", "pcap": "available", "pcapng": "available", "packet_export": "available", "recorder": "unconfigured", "delivery": "disabled", "decoder": "unavailable"}
	for _, tool := range []string{"tshark", "dumpcap"} {
		f[tool] = "missing"
		if _, err := exec.LookPath(tool); err == nil {
			f[tool] = "detected"
		}
	}
	if s.Recording.Ring > 0 {
		f["recorder"] = "opt-in"
	}
	if s.Limits.Jobs > 0 && TShark() != "" {
		f["decoder"] = "on demand"
	}
	return f
}

// TShark accepts only non-writable, system-installed binaries. Never run as root.
func TShark() string {
	if os.Geteuid() == 0 {
		return ""
	}
	path, e := exec.LookPath("tshark")
	if e != nil || path != "/usr/bin/tshark" && path != "/usr/local/bin/tshark" && path != "/opt/homebrew/bin/tshark" {
		return ""
	}
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil {
		return ""
	}
	for p := resolved; p != "/"; p = filepath.Dir(p) {
		info, e := os.Stat(p)
		if e != nil || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid()) {
			return ""
		}
	}
	return resolved
}

func (s Settings) Admin() bool   { return s.Role == "" || s.Role == "admin" }
func (s Settings) Export() bool  { return s.Admin() || s.Role == "export" }
func (s Settings) Inspect() bool { return s.Export() || s.Role == "inspect" }
