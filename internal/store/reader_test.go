package store

import (
	"context"
	"testing"
	"time"
	"wirehound/internal/model"
)

func TestHistoryReaderDoesNotBlockProbe(t *testing.T) {
	st := openTest(t, settings(t))
	defer st.Close()
	held, err := st.historyReader.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := st.Inspector(ctx, model.LocalQuery{Filter: model.Filter{Dataset: "x"}}, "day", time.Now())
		done <- err
	}()
	deadline := time.Now().Add(500 * time.Millisecond)
	for st.historyReader.Stats().WaitCount == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if st.historyReader.Stats().WaitCount == 0 {
		t.Fatal("history did not reach the occupied reader")
	}
	probe, cancelProbe := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancelProbe()
	if _, err := st.MonitorProbe(probe, "x"); err != nil {
		t.Fatal("history blocked foreground", err)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
