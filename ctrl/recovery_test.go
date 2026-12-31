package ctrl

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/zema1/watchvuln/grab"
)

type scriptedSource struct {
	name   string
	keys   []string
	fail   bool
	limits []int
}

func (s *scriptedSource) ProviderInfo() *grab.Provider   { return &grab.Provider{Name: s.name} }
func (s *scriptedSource) IsValuable(*grab.VulnInfo) bool { return true }

func (s *scriptedSource) GetUpdate(_ context.Context, limit int) ([]*grab.VulnInfo, error) {
	s.limits = append(s.limits, limit)
	var items []*grab.VulnInfo
	for _, key := range s.keys {
		items = append(items, &grab.VulnInfo{UniqueKey: key, Title: key, Severity: grab.High, Creator: s})
	}
	if s.fail {
		return items, errors.New("request failed with confidential data")
	}
	return items, nil
}

func newPollingApp(t *testing.T, sources ...grab.Grabber) *WatchVulnApp {
	t.Helper()
	app, err := NewApp(&WatchVulnAppConfig{
		DBConn:  "sqlite3://" + t.Name() + "?mode=memory&cache=shared&_pragma=foreign_keys(1)",
		Sources: []string{"struts2"},
		Pusher:  []map[string]string{{"type": "webhook", "url": "https://example.invalid"}},
	})
	require.NoError(t, err)
	t.Cleanup(app.Close)
	app.grabbers = sources
	return app
}

func TestSourceRecoverySeedsBeforeNotifying(t *testing.T) {
	ctx := context.Background()
	healthy := &scriptedSource{name: "healthy", keys: []string{"known"}}
	late := &scriptedSource{name: "late", fail: true, keys: []string{"old"}}
	app := newPollingApp(t, late, healthy)
	success, failed := app.initData(ctx)
	require.Equal(t, []grab.Grabber{healthy}, success)
	require.Equal(t, []grab.Grabber{late}, failed)

	// A second failed attempt must not discard a healthy source's update
	// or persist a partially fetched baseline.
	healthy.keys = []string{"known", "fresh"}
	updates, err := app.collectUpdate(ctx)
	require.ErrorContains(t, err, "initialization failed for late")
	require.NotContains(t, err.Error(), "confidential")
	require.Len(t, updates, 1)
	require.Equal(t, "fresh", updates[0].UniqueKey)
	count, err := app.db.VulnInformation.Query().Count(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, count)

	late.fail = false
	updates, err = app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Empty(t, updates)
	require.Empty(t, app.pendingInit)
	late.keys = []string{"old", "new"}
	updates, err = app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Len(t, updates, 1)
	require.Equal(t, "new", updates[0].UniqueKey)
	require.Equal(t, []int{InitPageLimit, InitPageLimit, InitPageLimit, UpdatePageLimit}, late.limits)
	require.Equal(t, []int{InitPageLimit, UpdatePageLimit, UpdatePageLimit, UpdatePageLimit}, healthy.limits)
}

func TestSourceRecoveryDiffAndTransientFailure(t *testing.T) {
	ctx := context.Background()
	source := &scriptedSource{name: "source", keys: []string{"first"}}
	app := newPollingApp(t, source)
	// Diff mode enters collectUpdate directly and must report new records.
	updates, err := app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Len(t, updates, 1)

	source.fail = true
	source.keys = []string{"first", "second"}
	updates, err = app.collectUpdate(ctx)
	require.ErrorContains(t, err, "update failed for source")
	require.Empty(t, updates)
	source.fail = false
	updates, err = app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Len(t, updates, 1)
	require.Equal(t, "second", updates[0].UniqueKey)
	require.Equal(t, []int{UpdatePageLimit, UpdatePageLimit, UpdatePageLimit}, source.limits)
}

func TestSourceRecoveryKeepsAVDDetails(t *testing.T) {
	ctx := context.Background()
	source := &scriptedSource{name: "aliyun-avd"}
	app := newPollingApp(t, source)
	legacy, err := app.db.VulnInformation.Create().
		SetKey("AVD-2020-001").
		SetDescription("Saved details").
		SetSeverity(string(grab.High)).
		SetCve("CVE-2020-10001").
		SetDisclosure("2020-01-01").
		SetSolutions("Saved recommendations").
		SetReferences([]string{"https://example.invalid/notice"}).
		SetTags([]string{"existing"}).
		SetPushed(true).
		Save(ctx)
	require.NoError(t, err)

	item := &grab.VulnInfo{
		UniqueKey: legacy.Key,
		Title:     "Updated title",
		Severity:  grab.High,
		From:      "https://example.invalid/updated",
	}
	changed, err := app.createOrUpdate(ctx, source.ProviderInfo(), item)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, legacy.Cve, item.CVE)
	saved, err := app.db.VulnInformation.Query().First(ctx)
	require.NoError(t, err)
	require.Equal(t, legacy.ID, saved.ID)
	require.True(t, saved.Pushed)
	require.Equal(t, legacy.Description, saved.Description)
	require.Equal(t, legacy.Solutions, saved.Solutions)
	require.Equal(t, legacy.Cve, saved.Cve)
	require.Equal(t, legacy.Disclosure, saved.Disclosure)
	require.Equal(t, legacy.References, saved.References)
	require.Equal(t, legacy.Tags, saved.Tags)
	require.Equal(t, item.Title, saved.Title)
	require.Equal(t, item.From, saved.From)
}

func TestSourceRecoveryWhenAllSourcesFailStartup(t *testing.T) {
	ctx := context.Background()
	a := &scriptedSource{name: "a", fail: true}
	b := &scriptedSource{name: "b", fail: true}
	app := newPollingApp(t, a, b)
	success, failed := app.initData(ctx)
	require.Empty(t, success)
	require.Equal(t, []grab.Grabber{a, b}, failed)

	for _, s := range []*scriptedSource{a, b} {
		s.fail = false
		s.keys = []string{"shared-history"}
	}
	updates, err := app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Empty(t, updates)
	require.Empty(t, app.pendingInit)

	a.keys = []string{"shared-update"}
	b.keys = []string{"shared-update"}
	updates, err = app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Len(t, updates, 1)
	require.Equal(t, "shared-update", updates[0].UniqueKey)
}

func TestSourceRecoveryPartialAdvisories(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"seebug", "venustech", "chaitin"} {
		t.Run(name, func(t *testing.T) {
			source := &scriptedSource{name: name}
			app := newPollingApp(t, source)
			legacy, err := app.db.VulnInformation.Create().
				SetKey("existing").SetSeverity(string(grab.Medium)).
				SetCve("CVE-2020-10001").SetDisclosure("2020-01-01").
				SetDescription("saved").SetSolutions("patch").
				SetReferences([]string{"https://example.invalid/notice"}).
				SetTags([]string{"detail"}).SetPushed(true).Save(ctx)
			require.NoError(t, err)
			update := &grab.VulnInfo{UniqueKey: legacy.Key, Title: "Updated title"}
			if name == "seebug" {
				update.Disclosure = "2026-01-01" // RSS update date
			}
			changed, err := app.createOrUpdate(ctx, source.ProviderInfo(), update)
			require.NoError(t, err)
			require.False(t, changed)
			require.Empty(t, update.Reason)
			saved, err := app.db.VulnInformation.Query().Only(ctx)
			require.NoError(t, err)
			require.Equal(t, legacy.ID, saved.ID)
			require.True(t, saved.Pushed)
			require.Equal(t, legacy.Severity, saved.Severity)
			require.Equal(t, legacy.Cve, saved.Cve)
			require.Equal(t, legacy.Disclosure, saved.Disclosure)
			require.Equal(t, legacy.Description, saved.Description)
			require.Equal(t, legacy.Solutions, saved.Solutions)
			require.Equal(t, legacy.Tags, saved.Tags)
			require.Equal(t, legacy.References, saved.References)
			update.Severity = grab.High
			changed, err = app.createOrUpdate(ctx, source.ProviderInfo(), update)
			require.NoError(t, err)
			require.True(t, changed)
			require.Len(t, update.Reason, 1)
		})
	}
}

type pendingRatingSource struct {
	scriptedSource
	items []*grab.VulnInfo
}

func (s *pendingRatingSource) GetUpdate(context.Context, int) ([]*grab.VulnInfo, error) {
	return s.items, nil
}

func TestSourceRecoveryHistoricalRatingIsNotAnAlert(t *testing.T) {
	ctx := context.Background()
	s := &pendingRatingSource{scriptedSource: scriptedSource{name: "venustech"}}
	app := newPollingApp(t, s)
	s.items = []*grab.VulnInfo{{UniqueKey: "old", Title: "initial notice"}}
	_, fail := app.initData(ctx)
	require.Empty(t, fail)
	s.items = []*grab.VulnInfo{{UniqueKey: "old", Severity: grab.High}, {UniqueKey: "fresh"}}
	updates, err := app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Len(t, updates, 1)
	require.Equal(t, "fresh", updates[0].UniqueKey)
	require.Empty(t, app.unratedBaseline)
	s.items = []*grab.VulnInfo{{UniqueKey: "old", Severity: grab.High}, {UniqueKey: "fresh", Severity: grab.High}}
	updates, err = app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Len(t, updates, 1)
	require.Equal(t, "fresh", updates[0].UniqueKey)
	require.Equal(t, grab.High, updates[0].Severity)
}
