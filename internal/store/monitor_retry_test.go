package store

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"

	"wirehound/internal/capture"
	"wirehound/internal/model"
	"wirehound/internal/signature"
	"wirehound/internal/source"
	"wirehound/internal/testcapture"
)

type finalBlock struct {
	block []byte
	stop  context.CancelFunc
}

func (d finalBlock) ReadBlock() ([]byte, uint32, error) { d.stop(); return d.block, 0, nil }
func (finalBlock) Close() error                         { return nil }

// Model a lost acknowledgement after the database has committed the batch.
type lostAck struct {
	*Store
	attempts int
	replayed int
	hits     int
}

func (s *lostAck) Commit(ctx context.Context, b source.Batch) (source.Stats, error) {
	s.attempts++
	result, err := s.Store.Commit(ctx, b)
	if s.attempts == 1 && err == nil {
		s.hits = len(b.Alerts)
		return result, context.DeadlineExceeded
	}
	s.replayed += result.Duplicates
	return result, err
}

func TestMonitorLostAcknowledgement(t *testing.T) {
	cfg := settings(t)
	cfg.MonitorInterface = "demo0"
	st := openTest(t, cfg)
	defer st.Close()
	sink := &lostAck{Store: st}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var block []byte
	_, err := capture.Read(ctx, bytes.NewReader(testcapture.Classic(12)), func(f capture.Frame) error {
		h := make([]byte, 26)
		binary.LittleEndian.PutUint32(h[16:], uint32(len(f.Data)))
		binary.LittleEndian.PutUint32(h[20:], uint32(f.Original))
		binary.LittleEndian.PutUint16(h[24:], 26)
		block = append(block, h...)
		block = append(block, f.Data...)
		block = append(block, make([]byte, (-len(block))&7)...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	rules, err := signature.Open(t.TempDir(), nets)
	if err != nil {
		t.Fatal(err)
	}
	if err = rules.Replace([]byte(`alert ip any any -> any any (msg:"Fixture"; sid:123;)`)); err != nil {
		t.Fatal(err)
	}
	m := source.Monitor{Reader: finalBlock{block, cancel}, Rules: rules, Dataset: "retry", Scope: "lan", Interface: "demo0", Limit: 64}
	if err = m.Receive(ctx, "", nets, sink); err != nil {
		t.Fatal(err)
	}
	var hits int
	if err = st.db.QueryRow("SELECT count(*) FROM signature").Scan(&hits); err != nil {
		t.Fatal(err)
	}
	sum, err := st.Summary(t.Context(), model.Filter{Dataset: "retry"})
	if err != nil || sum.Total != "1728" || sum.Receipts != 6 || sink.attempts != 2 || sink.replayed != 6 || hits == 0 || hits != sink.hits {
		t.Fatal(err, sum.Total, sum.Receipts, sink.attempts, sink.replayed, hits, sink.hits)
	}
}
