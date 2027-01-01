package ctrl

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/zema1/watchvuln/ent/vulninformation"
	"github.com/zema1/watchvuln/grab"
	"github.com/zema1/watchvuln/push"
)

type chaitinNotifications struct{ keys []string }

func (p *chaitinNotifications) PushRaw(r *push.RawMessage) error {
	p.keys = append(p.keys, r.Content.(*grab.VulnInfo).UniqueKey)
	return nil
}

func TestChaitinOfflineDefaults(t *testing.T) {
	var config WatchVulnAppConfig
	config.Init()
	require.Equal(t, strings.Split(DefaultSources, ","), config.Sources)
	require.Contains(t, config.Sources, "chaitin")
	require.True(t, *config.EnableCVEFilter)
	selected := WatchVulnAppConfig{Sources: []string{"oscs"}}
	selected.Init()
	require.Equal(t, []string{"oscs"}, selected.Sources)
	source := &scriptedSource{name: "chaitin", keys: []string{"ct"}}
	app := newPollingApp(t, source)
	app.initData(context.Background())
	_, err := app.collectUpdate(context.Background())
	require.NoError(t, err)
	require.Equal(t, []int{3, 3}, source.limits)
}

func TestChaitinOfflinePushNewHighAndCritical(t *testing.T) {
	ctx := context.Background()
	s := &pendingRatingSource{scriptedSource: scriptedSource{name: "chaitin"}}
	app := newPollingApp(t, s)
	*app.config.NoGithubSearch = true
	p := &chaitinNotifications{}
	app.rawPusher = p
	app.textPusher = push.MultiTextPusher()
	creator := grab.NewChaitinCrawler()
	makeItem := func(key, cve string, severity grab.SeverityLevel, created time.Time) *grab.VulnInfo {
		return &grab.VulnInfo{UniqueKey: key, CVE: cve, Title: "English", Description: "English only", Creator: creator, Severity: severity, SourceCreatedAt: created}
	}
	prior := time.Now().Add(-time.Hour)
	s.items = []*grab.VulnInfo{makeItem("CT-1", "", grab.High, prior)}
	_, failed := app.initData(ctx)
	require.Empty(t, failed)
	require.Empty(t, p.keys)
	app.db.VulnInformation.Create().SetKey("other").SetPushed(true).SetCve("CVE-2099-2222").ExecX(ctx)
	now := time.Now()
	s.items = []*grab.VulnInfo{
		makeItem("CT-1", "", grab.High, prior),
		makeItem("CT-2", "CVE-2099-2222", grab.High, now),
		makeItem("CT-3", "CVE-2099-3333", grab.High, now),
		makeItem("CT-4", "CVE-2099-3333", grab.Critical, now),
		makeItem("CT-5", "", grab.Critical, now),
		makeItem("CT-6", "", grab.Medium, now),
		makeItem("CT-7", "", grab.High, prior),
		makeItem("CT-8", "", "", prior),
	}
	app.collectAndPush(ctx)
	require.Equal(t, []string{"CT-3", "CT-5"}, p.keys)
	require.Equal(t, 9, app.db.VulnInformation.Query().CountX(ctx))
	require.Equal(t, 3, app.db.VulnInformation.Query().Where(vulninformation.Pushed(true)).CountX(ctx))
	s.items = []*grab.VulnInfo{makeItem("CT-3", "CVE-2099-3333", grab.High, now), makeItem("CT-8", "", grab.High, prior)}
	app.collectAndPush(ctx)
	require.Equal(t, []string{"CT-3", "CT-5"}, p.keys)
}

func TestChaitinOfflineMissingCreationTime(t *testing.T) {
	app := &WatchVulnApp{chaitinSince: time.Date(2026, 12, 30, 17, 0, 0, 0, time.UTC)}
	v := &grab.VulnInfo{Reason: []string{grab.ReasonNewCreated}, Disclosure: "2026-12-30"}
	require.True(t, app.historicalChaitin(v))
	v.Disclosure = "2026-12-31"
	require.False(t, app.historicalChaitin(v))
	v.SourceCreatedAt = app.chaitinSince.Add(-time.Minute)
	require.True(t, app.historicalChaitin(v))
	v.Reason = []string{grab.ReasonSeverityUpdated}
	require.False(t, app.historicalChaitin(v))
}

type cveTransport func(*http.Request) (*http.Response, error)

func (f cveTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestChaitinOfflineEnrichOnlyNewNotifications(t *testing.T) {
	ctx := context.Background()
	s := &pendingRatingSource{scriptedSource: scriptedSource{name: "chaitin"}}
	app := newPollingApp(t, s)
	*app.config.NoGithubSearch = true
	p := &chaitinNotifications{}
	app.rawPusher, app.textPusher = p, push.MultiTextPusher()
	creator := grab.NewChaitinCrawler()
	item := func(key, cve string, severity grab.SeverityLevel) *grab.VulnInfo {
		return &grab.VulnInfo{UniqueKey: key, CVE: cve, Title: cve, Severity: severity, Creator: creator, SourceCreatedAt: time.Now()}
	}
	calls := 0
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = cveTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		require.Equal(t, "https://cveawg.mitre.org/api/cve/CVE-2099-1234", r.URL.String())
		body := `{"cveMetadata":{"state":"PUBLISHED","cveId":"CVE-2099-1234"},"containers":{"cna":{"descriptions":[{"lang":"en","value":"Public text"}]}}}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	s.items = []*grab.VulnInfo{item("CT-1", "CVE-2099-1111", grab.High)}
	_, failed := app.initData(ctx)
	require.Empty(t, failed)
	require.Zero(t, calls)
	s.items = []*grab.VulnInfo{
		item("CT-2", "CVE-2099-2222", grab.Medium),
		item("CT-3", "CVE-2099-1234", grab.High),
		item("CT-4", "CVE-2099-1234", grab.Critical),
	}
	app.collectAndPush(ctx)
	require.Equal(t, 1, calls)
	require.Equal(t, []string{"CT-3"}, p.keys)
	lookup := func() string {
		return app.db.VulnInformation.Query().Where(vulninformation.Key("CT-3")).OnlyX(ctx).Description
	}
	require.Equal(t, "Public text", lookup())
	s.items = []*grab.VulnInfo{item("CT-3", "CVE-2099-1234", grab.High)}
	app.collectAndPush(ctx)
	require.Equal(t, "Public text", lookup())
	s.items[0].Description = "长亭后续更新"
	app.collectAndPush(ctx)
	require.Equal(t, "长亭后续更新", lookup())
	require.Equal(t, 1, calls)
	require.Equal(t, []string{"CT-3"}, p.keys)
}
