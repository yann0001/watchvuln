// Package health publishes a local, credential-free snapshot of the scheduler.
// Only the scheduler goroutine writes. Readers see an atomic file replacement.
package health

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const (
	fileEnv           = "WATCHVULN_HEALTH_FILE"
	HeartbeatInterval = time.Minute
	staleAfter        = 5 * HeartbeatInterval
	oscsStaleDays     = 30

	Starting   = "starting"
	Waiting    = "waiting"
	Sleeping   = "sleeping"
	Collecting = "collecting"
	Pushing    = "pushing"
	Stopped    = "stopped"
)

var (
	id             = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,100}$`)
	errUnavailable = errors.New("health snapshot unavailable")
	errUnhealthy   = errors.New("scheduler unhealthy")
)

type attempts struct {
	LastSuccess         *time.Time `json:"last_success_at,omitempty"`
	LastFailure         *time.Time `json:"last_failure_at,omitempty"`
	Successes           int        `json:"successes"`
	Failures            int        `json:"failures"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
}

func (a *attempts) record(ok bool) {
	now := time.Now().UTC()
	if ok {
		a.LastSuccess = &now
		a.Successes++
		a.ConsecutiveFailures = 0
	} else {
		a.LastFailure = &now
		a.Failures++
		a.ConsecutiveFailures++
	}
}

type source struct {
	attempts
	Status         string     `json:"status"`
	Items          int        `json:"items"`
	LastNew        *time.Time `json:"last_new_at,omitempty"`
	LatestPublic   *time.Time `json:"latest_public_at,omitempty"`
	StaleAfterDays int        `json:"stale_after_days,omitempty"`
	Freshness      string     `json:"freshness,omitempty"`
}

type snapshot struct {
	Schema    int               `json:"schema_version"`
	Version   string            `json:"version,omitempty"`
	Started   time.Time         `json:"started_at"`
	Heartbeat time.Time         `json:"heartbeat_at"`
	Phase     string            `json:"phase"`
	Status    string            `json:"status"`
	Sources   map[string]source `json:"sources"`
	Push      attempts          `json:"push"`
}

func (s *snapshot) status(now time.Time) string {
	switch s.Phase {
	case Waiting, Sleeping, Collecting, Pushing:
	default:
		return "unhealthy"
	}
	if now.Sub(s.Heartbeat) > staleAfter || s.Heartbeat.After(now.Add(HeartbeatInterval)) {
		return "unhealthy"
	}
	available := 0
	degraded := false
	for name, src := range s.Sources {
		if name == "oscs" {
			src.StaleAfterDays = oscsStaleDays
			src.Freshness = OSCSFreshness(src.LatestPublic, now)
			degraded = src.Freshness != "fresh"
			s.Sources[name] = src
		}
		if src.Status == "ok" && src.Items > 0 && src.LastSuccess != nil && src.ConsecutiveFailures == 0 {
			available++
		}
	}
	if available == 0 {
		return "unhealthy"
	}
	if degraded || available < len(s.Sources) || s.Push.ConsecutiveFailures > 0 {
		return "degraded"
	}
	return "healthy"
}

// OSCSFreshness applies only to OSCS. A quiet, low-volume source such as
// Struts2 should not be judged using another source's publishing cadence.
func OSCSFreshness(latest *time.Time, now time.Time) string {
	if latest == nil || latest.IsZero() || latest.After(now.Add(5*time.Minute)) {
		return "unknown"
	}
	if now.Sub(*latest) >= oscsStaleDays*24*time.Hour {
		return "stale"
	}
	return "fresh"
}

// Monitor is optional. A nil monitor deliberately performs no I/O.
type Monitor struct {
	path  string
	state snapshot
}

func New(version string) (*Monitor, error) {
	path := os.Getenv(fileEnv)
	if path == "" {
		return nil, nil
	}
	// Refuse an unrelated file (e.g. the SQLite database) or a symlink.
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		if _, err := read(path); err != nil {
			return nil, errUnavailable
		}
	}
	if !id.MatchString(version) {
		version = ""
	}
	m := &Monitor{path: path, state: snapshot{
		Schema: 1, Version: version, Started: time.Now().UTC(), Sources: make(map[string]source),
	}}
	if err := m.Publish(Starting); err != nil {
		return nil, err
	}
	return m, nil
}

// Source counts rows before deduplication, not new notifications. An empty list
// is recorded separately from a request error and cannot prove availability.
func (m *Monitor) Source(name string, items int, ok bool) error {
	return m.RecordSource(name, items, ok, time.Time{}, false)
}

// RecordSource records only committed additions after the initial baseline.
func (m *Monitor) RecordSource(name string, items int, ok bool, latest time.Time, created bool) error {
	if m == nil || !id.MatchString(name) {
		return nil
	}
	src := m.state.Sources[name]
	src.Items = items
	switch {
	case !ok:
		src.Items = 0
		src.Status = "failed"
		src.record(false)
	case items == 0:
		src.Status = "empty"
		src.ConsecutiveFailures = 0 // No request error, but no evidence of supply either.
	default:
		src.Status = "ok"
		src.record(true)
		if created {
			src.LastNew = src.LastSuccess
		}
		src.LatestPublic = nil
		if !latest.IsZero() {
			src.LatestPublic = &latest
		}
	}
	m.state.Sources[name] = src
	// A long running collection can still make progress. Only refresh on
	// actual completions so a stalled collector eventually fails the check.
	if time.Since(m.state.Heartbeat) >= HeartbeatInterval {
		return m.Publish(m.state.Phase)
	}
	return nil
}

// Push records the final outcome once per notification, after any retries.
func (m *Monitor) Push(ok bool) {
	if m != nil {
		m.state.Push.record(ok)
	}
}

func (m *Monitor) Publish(phase string) error {
	if m == nil {
		return nil
	}
	m.state.Phase = phase
	m.state.Heartbeat = time.Now().UTC()
	m.state.Status = m.state.status(m.state.Heartbeat)
	f, err := os.CreateTemp(filepath.Dir(m.path), ".watchvuln-health-*")
	if err != nil {
		return errUnavailable
	}
	defer os.Remove(f.Name())
	encodeErr := json.NewEncoder(f).Encode(&m.state)
	if err := f.Close(); err != nil || encodeErr != nil || os.Rename(f.Name(), m.path) != nil {
		return errUnavailable
	}
	return nil
}

func read(path string) (snapshot, error) {
	var s snapshot
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return s, errUnavailable
	}
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &s) != nil || s.Schema != 1 || s.Sources == nil ||
		s.Started.IsZero() || s.Heartbeat.Before(s.Started) || (s.Version != "" && !id.MatchString(s.Version)) {
		return s, errUnavailable
	}
	switch s.Phase {
	case Starting, Waiting, Sleeping, Collecting, Pushing, Stopped:
	default:
		return s, errUnavailable
	}
	for name, src := range s.Sources {
		if !id.MatchString(name) || (src.Status != "ok" && src.Status != "failed" && src.Status != "empty") {
			return s, errUnavailable
		}
	}
	return s, nil
}

// Check recomputes freshness even if the last writer recorded healthy.
// A degraded scheduler is still working and must not trigger restarts.
func Check(out io.Writer) error {
	s, err := read(os.Getenv(fileEnv))
	if err != nil {
		_, _ = io.WriteString(out, "{\"status\":\"unhealthy\",\"reason\":\"unavailable\"}\n")
		return errUnavailable
	}
	s.Status = s.status(time.Now().UTC())
	if err := json.NewEncoder(out).Encode(s); err != nil {
		return errUnavailable
	}
	if s.Status == "unhealthy" {
		return errUnhealthy
	}
	return nil
}
