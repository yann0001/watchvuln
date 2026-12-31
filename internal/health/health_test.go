package health

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newTestMonitor(t *testing.T) *Monitor {
	t.Helper()
	t.Setenv(fileEnv, filepath.Join(t.TempDir(), "health.json"))
	m, err := New("v2.7.0+12345678")
	require.NoError(t, err)
	return m
}

func checkStatus(t *testing.T, want string) snapshot {
	t.Helper()
	var out bytes.Buffer
	err := Check(&out)
	if want == "unhealthy" {
		require.Error(t, err)
	} else {
		require.NoError(t, err)
	}
	var got snapshot
	require.NoError(t, json.Unmarshal(out.Bytes(), &got))
	require.Equal(t, want, got.Status)
	return got
}

func TestHealthSourceAndPushRecovery(t *testing.T) {
	m := newTestMonitor(t)
	checkStatus(t, "unhealthy")
	m.Source("one", 0, true)
	m.Source("two", 4, false)
	require.NoError(t, m.Publish(Waiting))
	state := checkStatus(t, "unhealthy")
	require.Equal(t, "empty", state.Sources["one"].Status)
	require.Zero(t, state.Sources["two"].Items)

	m.Source("one", 20, true)
	m.Source("two", 0, false)
	require.NoError(t, m.Publish(Sleeping))
	state = checkStatus(t, "degraded")
	require.Equal(t, 2, state.Sources["two"].ConsecutiveFailures)
	require.NotNil(t, state.Sources["two"].LastFailure)
	require.Nil(t, state.Sources["two"].LastSuccess)
	m.Source("two", 4, true)
	m.Push(false)
	require.NoError(t, m.Publish(Pushing))
	state = checkStatus(t, "degraded")
	require.Zero(t, state.Sources["two"].ConsecutiveFailures)
	require.Equal(t, 1, state.Push.ConsecutiveFailures)
	m.Push(true)
	require.NoError(t, m.Publish(Waiting))
	state = checkStatus(t, "healthy")
	require.NotNil(t, state.Sources["two"].LastSuccess)
	require.Equal(t, 2, state.Sources["two"].Failures)
	require.Equal(t, 1, state.Push.Failures)
	require.Zero(t, state.Push.ConsecutiveFailures)
	require.NotNil(t, state.Push.LastFailure)
	require.NotNil(t, state.Push.LastSuccess)
	require.Equal(t, "v2.7.0+12345678", state.Version)
	m.Source("one", 0, false)
	m.Source("two", 0, false)
	require.NoError(t, m.Publish(Waiting))
	checkStatus(t, "unhealthy")
}

func TestHealthFreshnessAndRestart(t *testing.T) {
	m := newTestMonitor(t)
	m.Source("source", 1, true)
	require.NoError(t, m.Publish(Waiting))
	info, err := os.Stat(m.path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	state := checkStatus(t, "healthy")
	state.Started = time.Now().UTC().Add(-time.Hour)
	state.Heartbeat = state.Started
	raw, err := json.Marshal(state)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(m.path, raw, 0600))
	// Check recalculates the status instead of trusting the saved value.
	checkStatus(t, "unhealthy")

	require.NoError(t, m.Publish(Sleeping))
	checkStatus(t, "healthy")
	restarted, err := New("next")
	require.NoError(t, err)
	state = checkStatus(t, "unhealthy")
	require.Empty(t, state.Sources)
	require.Equal(t, Starting, state.Phase)
	restarted.Source("one", 10, true)
	require.NoError(t, restarted.Publish(Stopped))
	checkStatus(t, "unhealthy")
}

func TestHealthDisabledAndInvalidDestination(t *testing.T) {
	t.Setenv(fileEnv, "")
	m, err := New("test")
	require.NoError(t, err)
	require.Nil(t, m)
	m.Source("disabled", 1, true)
	m.Push(false)
	require.NoError(t, m.Publish(Waiting))
	checkStatus(t, "unhealthy")

	path := filepath.Join(t.TempDir(), "private")
	t.Setenv(fileEnv, path)
	require.NoError(t, os.WriteFile(path, []byte("confidential"), 0600))
	_, err = New("test")
	require.ErrorIs(t, err, errUnavailable)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "confidential", string(data))
	var out bytes.Buffer
	require.Error(t, Check(&out))
	require.NotContains(t, out.String(), "confidential")
	require.NotContains(t, out.String(), path)
}

func TestHealthProgressAndEmptyResult(t *testing.T) {
	m := newTestMonitor(t)
	require.NoError(t, m.Source("one", 5, true))
	require.NoError(t, m.Publish(Collecting))
	require.NoError(t, m.Source("late", 0, false))
	m.state.Heartbeat = time.Now().Add(-staleAfter)
	require.NoError(t, m.Source("late", 0, true))
	state := checkStatus(t, "degraded")
	require.Equal(t, Collecting, state.Phase)
	require.Equal(t, "empty", state.Sources["late"].Status)
	require.Nil(t, state.Sources["late"].LastSuccess)
	require.Zero(t, state.Sources["late"].ConsecutiveFailures)
	require.NoError(t, m.Source("late", 0, false))
	require.NoError(t, m.Publish(Waiting))
	state = checkStatus(t, "degraded")
	require.Equal(t, 1, state.Sources["late"].ConsecutiveFailures)
	require.Equal(t, 2, state.Sources["late"].Failures)
}

func TestHealthOSCSFreshnessIsIndependent(t *testing.T) {
	m := newTestMonitor(t)
	now := time.Now().UTC()
	old := now.Add(-30 * 24 * time.Hour)
	require.Equal(t, "stale", OSCSFreshness(&old, now))
	require.Equal(t, "fresh", OSCSFreshness(&old, now.Add(-time.Second)))
	future := now.Add(time.Hour)
	require.Equal(t, "unknown", OSCSFreshness(&future, now))
	require.NoError(t, m.RecordSource("oscs", 10, true, old, false))
	require.NoError(t, m.Publish(Waiting))
	src := checkStatus(t, "degraded").Sources["oscs"]
	require.Equal(t, "ok", src.Status)
	require.Equal(t, "stale", src.Freshness)
	require.Equal(t, 30, src.StaleAfterDays)
	require.True(t, src.LatestPublic.Equal(old))
	require.NotNil(t, src.LastSuccess)
	require.Nil(t, src.LastNew)
	require.Zero(t, src.Failures)
	require.NoError(t, m.Source("Struts2", 1, true))
	require.NoError(t, m.RecordSource("oscs", 10, true, now, true))
	require.NoError(t, m.Publish(Waiting))
	state := checkStatus(t, "healthy")
	require.Empty(t, state.Sources["Struts2"].Freshness)
	fresh := state.Sources["oscs"]
	require.Equal(t, "fresh", fresh.Freshness)
	require.NotNil(t, fresh.LastNew)
	require.NoError(t, m.Source("oscs", 0, false))
	require.NoError(t, m.Publish(Waiting))
	failed := checkStatus(t, "degraded").Sources["oscs"]
	require.Equal(t, "failed", failed.Status)
	require.Equal(t, fresh.LastNew, failed.LastNew)
	require.True(t, failed.LatestPublic.Equal(now))
	require.NoError(t, m.RecordSource("oscs", 10, true, time.Time{}, false))
	require.NoError(t, m.Publish(Waiting))
	unknown := checkStatus(t, "degraded").Sources["oscs"]
	require.Equal(t, "unknown", unknown.Freshness)
	require.Nil(t, unknown.LatestPublic)
	require.Equal(t, fresh.LastNew, unknown.LastNew)
}
