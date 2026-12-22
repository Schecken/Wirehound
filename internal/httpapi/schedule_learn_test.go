//go:build go1.25

package httpapi

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
	"wirehound/internal/appdb"
	"wirehound/internal/config"
)

func TestScheduledLearningClock(t *testing.T) {
	folder := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		api, _ := New(host, config.Settings{ReceiverDataset: "live", MonitorInterface: "lan", DataDir: folder}, &trainingSource{end: time.Now().Unix() / 10}, time.Now)
		h := api.(*server)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go h.scheduledLearning(ctx)
		synctest.Wait()
		advance := func() { time.Sleep(30 * time.Minute); synctest.Wait() }
		advance()
		if h.learner.Model() != nil {
			t.Fatal("automatic training must default off")
		}
		if err := h.learner.Schedule(true); err != nil {
			t.Fatal(err)
		}
		advance()
		if !h.learner.Model().Valid() || len(h.history.Samples) != 80 {
			t.Fatal("first automatic pass", h.lastTraining)
		}
		advance()
		if len(h.history.Samples) != 80 {
			t.Fatal("overlap counted twice")
		}
		if err := h.learner.Schedule(false); err != nil {
			t.Fatal(err)
		}
		before := h.nextTraining
		advance()
		if !h.nextTraining.Equal(before) || !appdb.OpenLearner(folder).Model().Valid() {
			t.Fatal("pause did not preserve the trained model")
		}
	})
}
