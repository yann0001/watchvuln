package ctrl

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/zema1/watchvuln/ent/vulninformation"
)

// Startup runs schema migration on the existing file, including after a driver upgrade.
func TestSQLiteReopenPreservesNotifications(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "history.sqlite3")
	open := func() *WatchVulnApp {
		t.Helper()
		app, err := NewApp(&WatchVulnAppConfig{
			DBConn:  "sqlite3://" + filepath.ToSlash(path),
			Sources: []string{"struts2"},
			Pusher:  []map[string]string{{"type": "webhook", "url": "https://example.invalid"}},
		})
		require.NoError(t, err)
		return app
	}
	history := map[string]bool{"already-sent": true, "pending": false}
	func() {
		app := open()
		defer app.Close()
		for key, pushed := range history {
			_, err := app.db.VulnInformation.Create().SetKey(key).SetPushed(pushed).
				SetDescription("保留原始详情").SetTags([]string{"test"}).Save(ctx)
			require.NoError(t, err)
		}
	}()
	app := open()
	defer app.Close()
	for key, pushed := range history {
		row, err := app.db.VulnInformation.Query().Where(vulninformation.Key(key)).Only(ctx)
		require.NoError(t, err)
		require.Equal(t, pushed, row.Pushed)
		require.Equal(t, "保留原始详情", row.Description)
		require.Equal(t, []string{"test"}, row.Tags)
	}
}
