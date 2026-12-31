package grab

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type avdRoundTrip func(*http.Request) (*http.Response, error)

func (f avdRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func avdResponse(status int, typ, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {typ}}, Body: io.NopCloser(strings.NewReader(body))}
}

const avdFixture = `{"code":200,"data":{"page":1,"size":2,"total_pages":2,"items":[
{"avd_id":"AVD-2000-1","cve_id":"CVE-2000-1001","display_title":"A","severity":"HIGH","release_time":"2000-01-02 12:00:00"},
{"avd_id":"AVD-2000-2","title_cn":"B","severity":"严重","release_time":"2000-01-02T01:00:00+08:00"}]}}`

func TestAVDList(t *testing.T) {
	a := NewAVDCrawler().(*AVDCrawler)
	calls := 0
	a.client.Transport = avdRoundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		require.Equal(t, fmt.Sprintf("https://avd.aliyun.com/api/v1/vulns/high-risk?page=%d&size=20", calls), req.URL.String())
		body := avdFixture
		if calls == 2 {
			body = strings.Replace(body, `"page":1`, `"page":2`, 1)
			body = strings.Replace(body, "AVD-2000-1", "AVD-2000-3", 1)
		}
		return avdResponse(200, "application/json; charset=utf-8", body), nil
	})
	items, err := a.GetUpdate(context.Background(), 3)
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	require.Len(t, items, 3)
	require.Equal(t, "AVD-2000-1", items[0].UniqueKey)
	require.Equal(t, "https://avd.aliyun.com/vuln/AVD-2000-1", items[0].From)
	require.Equal(t, "CVE-2000-1001", items[0].CVE)
	require.Equal(t, "2000-01-02", items[0].Disclosure)
	require.True(t, a.IsValuable(items[0]))
	require.Equal(t, Critical, items[1].Severity)
	require.Empty(t, items[1].CVE)
	require.Equal(t, "B", items[1].Title)
	require.Same(t, a, items[1].Creator)
	require.False(t, a.IsValuable(&VulnInfo{Severity: Medium}))
}

func TestAVDHighRiskLevels(t *testing.T) {
	a := NewAVDCrawler().(*AVDCrawler)
	a.client.Transport = avdRoundTrip(func(*http.Request) (*http.Response, error) {
		return avdResponse(200, "application/json", `{"code":200,"data":{"page":1,"total_pages":1,"size":20,"items":[
            {"avd_id":"AVD-2000-1","display_title":"A","severity":"important","release_time":"2000-01-02"},
            {"avd_id":"AVD-2000-2","display_title":"B","severity":"critical","release_time":"2000-01-03"}]}}`), nil
	})
	items, err := a.GetUpdate(context.Background(), 3)
	require.NoError(t, err)
	require.Len(t, items, 2)
	require.Equal(t, High, items[0].Severity)
	require.Equal(t, Critical, items[1].Severity)
	for _, item := range items {
		require.True(t, a.IsValuable(item))
	}
}

func TestAVDRejectInvalidPages(t *testing.T) {
	for _, tc := range []struct {
		name, typ, body string
		status          int
	}{
		{"verification", "text/html", "<html>private-value</html>", 200},
		{"denied", "application/json", "private-value", 403},
		{"redirect", "text/html", "private-value", 302},
		{"limited", "text/plain", "private-value", 429},
		{"invalid", "application/json", "private-value", 200},
		{"error code", "application/json", strings.Replace(avdFixture, "200", "403", 1), 200},
		{"empty", "application/json", `{"code":0,"data":{"page":1,"size":20,"total_pages":1,"items":[]}}`, 200},
		{"short", "application/json", strings.Replace(avdFixture, `"size":2`, `"size":20`, 1), 200},
		{"bad ID", "application/json", strings.Replace(avdFixture, "AVD-2000-1", "AVD-../bad", 1), 200},
		{"bad date", "application/json", strings.Replace(avdFixture, "2000-01-02", "invalid", 1), 200},
		{"unknown level", "application/json", strings.Replace(avdFixture, "HIGH", "private-value", 1), 200},
		{"oversize", "application/json", avdFixture + strings.Repeat(" ", avdMaxBody), 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := NewAVDCrawler().(*AVDCrawler)
			a.client.Transport = avdRoundTrip(func(*http.Request) (*http.Response, error) { return avdResponse(tc.status, tc.typ, tc.body), nil })
			items, err := a.GetUpdate(context.Background(), 1)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private-value")
			require.Empty(t, items)
		})
	}
}

func TestAVDFailedBaseline(t *testing.T) {
	a := NewAVDCrawler().(*AVDCrawler)
	a.client.Transport = avdRoundTrip(func(*http.Request) (*http.Response, error) {
		return avdResponse(200, "application/json", avdFixture), nil
	})
	items, err := a.GetUpdate(context.Background(), 3)
	require.Error(t, err)
	require.Empty(t, items)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.client.Transport = avdRoundTrip(func(req *http.Request) (*http.Response, error) { return nil, req.Context().Err() })
	_, err = a.GetUpdate(ctx, 1)
	require.ErrorIs(t, err, context.Canceled)
}
