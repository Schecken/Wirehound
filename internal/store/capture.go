package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"
	"wirehound/internal/accounting"
	"wirehound/internal/capture"
	"wirehound/internal/model"
)

func regular(path string) (*os.File, error) {
	file, e := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	info, e := file.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > capture.MaxFile {
		file.Close()
		return nil, errors.New("expected regular capture up to 1 GiB")
	}
	return file, nil
}

func (st *Store) OpenCapture(ctx context.Context, path, id string, nets []netip.Prefix) (s capture.Stats, err error) {
	if !model.ValidID(id) || len(nets) == 0 || len(nets) > 64 {
		return s, errors.New("provide dataset and 1–64 local networks")
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return s, err
	}
	file, err := regular(path)
	if err != nil {
		return s, err
	}
	defer file.Close()
	if err = st.reserve(); err != nil {
		return s, err
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		return s, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "INSERT INTO dataset VALUES(?,?,?, 'ip',1)", id, networks(nets), "capture"); err != nil {
		return s, fmt.Errorf("use a fresh dataset: %w", err)
	}
	writer, err := newFlowWriter(ctx, tx, id)
	if err != nil {
		return s, err
	}
	hash := sha256.New()
	indexed := 0
	s, err = capture.Read(ctx, io.TeeReader(file, hash), func(p capture.Frame) error {

		indexed++
		if indexed%128 == 0 {
			if e := st.reserve(); e != nil {
				return e
			}
		}
		t := time.Unix(0, p.NS).UTC()
		scope := fmt.Sprintf("if%d", p.Interface)
		if p.Tagged {
			scope += fmt.Sprintf("/vlan%d", p.VLAN)
		}
		f := model.Flow{Dataset: id, Source: "capture", Epoch: "1", ID: strconv.Itoa(p.Number), Scope: scope, Generation: "frame", Start: t, End: t, Received: t, Src: p.Src, Dst: p.Dst, Bytes: uint64(p.IPBytes), Packets: 1, Counter: "delta", Basis: "ip", Protocol: uint8(p.Protocol), Version: 1, Kind: "flow", Final: true}
		if p.HasPorts {
			a, b := uint16(p.SrcPort), uint16(p.DstPort)
			f.SrcPort = &a
			f.DstPort = &b
		}
		dir, local, peer := accounting.Direction(f, nets)
		lp, rp := p.SrcPort, p.DstPort
		if dir == "download" || dir == "internal" && local > peer {
			lp, rp = rp, lp
			if dir == "internal" {
				local, peer = peer, local
			}
		}
		proto := map[int]string{6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6", 132: "SCTP"}[p.Protocol]
		if proto == "" {
			proto = fmt.Sprintf("IP %d", p.Protocol)
		}
		if p.Fragment {
			proto += " fragment"
		}
		endpoint := local
		if p.HasPorts {
			endpoint = net.JoinHostPort(local, strconv.Itoa(lp))
			peer = net.JoinHostPort(peer, strconv.Itoa(rp))
		}
		conv := fmt.Sprintf("%s · %s ↔ %s", proto, endpoint, peer)
		if _, e := writer.apply(ctx, f, nets); e != nil {
			return e
		}
		digest := sha256.Sum256(p.Data)
		_, e := tx.ExecContext(ctx, "INSERT INTO frame VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", id, p.Number, f.ID, scope+" · "+local, conv, proto, p.Offset, len(p.Data), p.Original, p.Link, p.Interface, digest[:])
		return e
	})
	if err != nil {
		return s, err
	}
	if s.Accepted == 0 {
		return s, fmt.Errorf("no usable IP packets: %+v", s)
	}
	stats, _ := json.Marshal(s)
	if _, err = tx.ExecContext(ctx, "INSERT INTO capture VALUES(?,?,?,?)", id, path, fmt.Sprintf("%x", hash.Sum(nil)), string(stats)); err != nil {
		return s, err
	}
	err = tx.Commit()
	st.history.hour.epoch.Add(1)
	return s, err
}
