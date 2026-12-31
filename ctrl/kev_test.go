package ctrl

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/zema1/watchvuln/ent/vulninformation"
	"github.com/zema1/watchvuln/grab"
)

func kevBatch(n int) []*grab.VulnInfo {
	var items []*grab.VulnInfo
	for i := 0; i < n; i++ {
		cve := fmt.Sprintf("CVE-2099-%04d", 1000+i)
		items = append(items, &grab.VulnInfo{CVE: cve, UniqueKey: cve + "_KEV", Title: "notice", Disclosure: "2099-12-16", Severity: grab.Critical})
	}
	return items
}

func TestKEVOfflineReconciliation(t *testing.T) {
	ctx := context.Background()
	source := &pendingRatingSource{scriptedSource: scriptedSource{name: "KEV"}, items: kevBatch(22)}
	app := newPollingApp(t, source)
	for i, v := range source.items[:10] {
		require.NoError(t, app.db.VulnInformation.Create().SetKey(v.UniqueKey).SetPushed(i == 0).SetTitle("legacy").Exec(ctx))
	}
	_, failed := app.initData(ctx)
	require.Empty(t, failed)
	rows := app.db.VulnInformation
	require.Equal(t, 22, rows.Query().CountX(ctx))
	require.Equal(t, 1, rows.Query().Where(vulninformation.Pushed(true)).CountX(ctx))
	saved := rows.Query().Where(vulninformation.Key(source.items[0].UniqueKey)).OnlyX(ctx)
	require.True(t, saved.Pushed)
	require.Equal(t, "notice", saved.Title)
	slices.Reverse(source.items)
	got, err := app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Empty(t, got)
	require.Equal(t, saved.UpdateTime, rows.GetX(ctx, saved.ID).UpdateTime)
	source.items = kevBatch(44)
	source.items[0].Tags = []string{"corrected"}
	got, err = app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Len(t, got, 22)
	require.Equal(t, []string{grab.ReasonNewCreated}, got[0].Reason)
	require.Equal(t, 44, rows.Query().CountX(ctx))
	require.True(t, rows.GetX(ctx, saved.ID).Pushed)
	_, failed = app.initData(ctx)
	require.Empty(t, failed)
	got, err = app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestKEVOfflineAtomicRetry(t *testing.T) {
	ctx := context.Background()
	s := &pendingRatingSource{scriptedSource: scriptedSource{name: "KEV"}, items: kevBatch(1)}
	peer := &scriptedSource{name: "peer", keys: []string{"old"}}
	app := newPollingApp(t, s, peer)
	_, failed := app.initData(ctx)
	require.Empty(t, failed)
	peer.keys = append(peer.keys, "new")
	s.items = kevBatch(60)
	s.items[0].Title = "correction"
	// Inject a uniqueness violation into the second INSERT after the
	// first 50 additions and one metadata edit have been executed.
	s.items = append(s.items, s.items[2])
	got, err := app.collectUpdate(ctx)
	require.Error(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "new", got[0].UniqueKey)
	rows := app.db.VulnInformation
	require.Equal(t, 3, rows.Query().CountX(ctx))
	require.Equal(t, "notice", rows.Query().Where(vulninformation.Key(s.items[0].UniqueKey)).OnlyX(ctx).Title)
	s.items = s.items[:60]
	got, err = app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Len(t, got, 59)
	require.Equal(t, 62, rows.Query().CountX(ctx))
	got, err = app.collectUpdate(ctx)
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestKEVOfflineDiskRestart(t *testing.T) {
	ctx := context.Background()
	db := "sqlite3://" + filepath.Join(t.TempDir(), "test.sqlite3")
	s := &pendingRatingSource{scriptedSource: scriptedSource{name: "KEV"}, items: kevBatch(2000)}
	open := func() *WatchVulnApp {
		app, err := NewApp(&WatchVulnAppConfig{DBConn: db, Sources: []string{"kev"}, Pusher: []map[string]string{{"type": "webhook", "url": "https://example.invalid"}}})
		require.NoError(t, err)
		app.grabbers = []grab.Grabber{s}
		_, failed := app.initData(ctx)
		require.Empty(t, failed)
		return app
	}
	first := open()
	key := s.items[0].UniqueKey
	links := []string{"https://example.invalid/reference"}
	first.db.VulnInformation.Update().Where(vulninformation.Key(key)).SetPushed(true).SetGithubSearch(links).ExecX(ctx)
	first.Close()
	s.items[0].Title = "new title"
	next := open()
	defer next.Close()
	row := next.db.VulnInformation.Query().Where(vulninformation.Key(key)).OnlyX(ctx)
	require.True(t, row.Pushed)
	require.Equal(t, links, row.GithubSearch)
	require.Equal(t, "new title", row.Title)
	s.items = kevBatch(2022)
	got, err := next.collectUpdate(ctx)
	require.NoError(t, err)
	require.Len(t, got, 22)
	require.Equal(t, 2022, next.db.VulnInformation.Query().CountX(ctx))
}
