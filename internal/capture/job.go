package capture

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"wirehound/internal/config"
)

type Query struct {
	Segments []string
	From, To *time.Time
	Address  string
	Deep     bool
	Filter   string
}
type Packet struct {
	Segment                   string
	Ordinal, Interface        int
	Time                      time.Time
	Summary, Protocol, Stream string
	Frame                     Frame `json:"-"`
}

func (r Ring) Inspect(ctx context.Context, q Query) ([]Packet, error) {
	if len(q.Segments) == 0 || len(q.Segments) > 16 || q.From != nil && q.To != nil && !q.From.Before(*q.To) {
		return nil, errors.New("choose 1–16 segments and a valid interval")
	}
	addr, err := netip.ParseAddr(q.Address)
	if q.Address != "" && err != nil {
		return nil, errors.New("invalid address")
	}
	m, e := r.List()
	if e != nil {
		return nil, ErrGone
	}
	var packets []Packet
	found, total := 0, 0
	interfaces := map[string]int{}
	for _, s := range m.Segments {
		if !slices.Contains(q.Segments, s.ID) {
			continue
		}
		found++
		b, e := r.verified(s)
		if e != nil {
			return nil, e
		}
		_, e = read(ctx, bytes.NewReader(b), true, func(f Frame) error {
			at := time.Unix(0, f.NS).UTC()
			if q.From != nil && at.Before(*q.From) || q.To != nil && !at.Before(*q.To) || addr.IsValid() && f.Src != addr && f.Dst != addr {
				return nil
			}
			total += len(f.Data)
			if total > 4<<20 || len(packets) >= 4096 {
				return errors.New("narrow selection to 4096 frames and 4 MiB")
			}
			if f.Interface >= len(s.Interfaces) {
				return ErrGone
			}
			orig := s.Interfaces[f.Interface]
			key := fmt.Sprint(s.Stream, "/", orig)
			if _, ok := interfaces[key]; !ok {
				if len(interfaces) >= 1024 {
					return ErrGone
				}
				interfaces[key] = len(interfaces)
			}
			f.Interface = interfaces[key]
			f.Data = bytes.Clone(f.Data)
			summary := fmt.Sprintf("Link %d · %d/%d B", f.Link, len(f.Data), f.Original)
			if f.Src.IsValid() {
				summary = fmt.Sprintf("%s → %s · IP %d · %d/%d B", f.Src, f.Dst, f.Protocol, len(f.Data), f.Original)
			}
			packets = append(packets, Packet{Segment: s.ID, Ordinal: f.Number, Interface: orig, Time: at, Summary: summary, Frame: f})
			return nil
		})
		if e != nil {
			return nil, e
		}
	}
	if found != len(q.Segments) {
		return nil, ErrGone
	}
	slices.SortStableFunc(packets, func(a, b Packet) int { return a.Time.Compare(b.Time) })
	if q.Deep && len(packets) > 0 {
		return dissect(ctx, packets, q.Filter)
	}
	return packets, nil
}

// DecodeSelected only receives frames already checked against the capture index.
func DecodeSelected(ctx context.Context, id string, frames []Frame, filter string) ([]Packet, error) {
	var packets []Packet
	for _, f := range frames {
		packets = append(packets, Packet{Segment: id, Ordinal: f.Number, Interface: f.Interface, Time: time.Unix(0, f.NS).UTC(), Summary: fmt.Sprintf("Link %d · %d/%d B", f.Link, len(f.Data), f.Original), Frame: f})
	}
	return dissect(ctx, packets, filter)
}

type limitedOutput struct{ bytes.Buffer }

func (b *limitedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 1<<20 {
		return 0, errors.New("decoder output limit")
	}
	return b.Buffer.Write(p)
}
func dissect(ctx context.Context, packets []Packet, filter string) ([]Packet, error) {
	tool := config.TShark()
	if tool == "" || len(filter) > 256 || strings.ContainsAny(filter, "\x00\r\n") {
		return nil, errors.New("decoder unavailable or invalid filter")
	}
	var frames []Frame
	for _, p := range packets {
		frames = append(frames, p.Frame)
	}
	args := []string{"-n", "-r", "-", "-T", "fields", "-e", "frame.number", "-e", "_ws.col.Protocol", "-e", "tcp.stream", "-e", "udp.stream"}
	if filter != "" {
		args = append(args, "-Y", filter)
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	dir, e := os.MkdirTemp("", "wirehound-job-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(dir)
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "XDG_CONFIG_HOME=" + dir, "TMPDIR=" + dir, "LC_ALL=C", "WIRESHARK_CONFIG_DIR=" + dir}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	var output limitedOutput
	cmd.Stdin = bytes.NewReader(encode(frames))
	cmd.Stdout = struct{ io.Writer }{&output}
	if e = cmd.Run(); e != nil {
		return nil, errors.New("decoder failed, timed out or rejected the filter")
	}
	var result []Packet
	for _, line := range strings.Split(strings.TrimSuffix(output.String(), "\n"), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 4 {
			return nil, ErrGone
		}
		n, e := strconv.Atoi(fields[0])
		if e != nil || n < 1 || n > len(packets) {
			return nil, ErrGone
		}
		p := packets[n-1]
		p.Protocol = fields[1]
		if fields[2] != "" {
			p.Stream = "tcp.stream == " + fields[2]
		} else if fields[3] != "" {
			p.Stream = "udp.stream == " + fields[3]
		}
		result = append(result, p)
	}
	return result, nil
}
