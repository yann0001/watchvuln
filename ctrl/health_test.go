package ctrl

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/zema1/watchvuln/internal/health"
	"github.com/zema1/watchvuln/push"
)

func setupHealth(t *testing.T, app *WatchVulnApp) {
	t.Helper()
	t.Setenv("WATCHVULN_HEALTH_FILE", filepath.Join(t.TempDir(), "health.json"))
	m, err := health.New("test")
	require.NoError(t, err)
	app.health = m
}

func TestHealthSleepingScheduler(t *testing.T) {
	src := &scriptedSource{name: "test", keys: []string{"baseline"}}
	app := newPollingApp(t, src)
	setupHealth(t, app)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app.initData(ctx)
	pulse := make(chan time.Time)
	go func() {
		pulse <- time.Date(2026, 1, 1, 3, 0, 0, 0, time.UTC)
		cancel()
	}()
	require.ErrorIs(t, app.schedule(ctx, nil, pulse), context.Canceled)
	var out bytes.Buffer
	require.NoError(t, health.Check(&out))
	require.Contains(t, out.String(), `"phase":"sleeping"`)
	require.Contains(t, out.String(), `"status":"healthy"`)
	require.Len(t, src.limits, 1)
}

type healthTestPusher struct{ err error }

func (p *healthTestPusher) PushRaw(*push.RawMessage) error { return p.err }

func TestHealthUpdatesAndDelivery(t *testing.T) {
	src := &scriptedSource{name: "test", keys: []string{"private-title"}}
	late := &scriptedSource{name: "late", fail: true}
	app := newPollingApp(t, src, late)
	setupHealth(t, app)
	ctx := context.Background()
	app.initData(ctx)
	check := func(status string) {
		t.Helper()
		app.reportHealth(health.Waiting)
		var out bytes.Buffer
		require.NoError(t, health.Check(&out))
		require.Contains(t, out.String(), `"status":"`+status+`"`)
		require.NotContains(t, out.String(), "private")
		require.NotContains(t, out.String(), "confidential")
	}
	check("degraded")
	late.fail = false
	late.keys = []string{"private-history"}
	p := &healthTestPusher{err: errors.New("failed")}
	app.rawPusher = p
	app.config.PushRetryCount = 0
	app.collectAndPush(ctx)
	check("healthy") // Existing items and no new notification is normal.
	src.keys = []string{"private-alert"}
	app.collectAndPush(ctx)
	check("degraded")
	p.err = nil
	src.keys = []string{"private-next"}
	app.collectAndPush(ctx)
	check("healthy")
}
