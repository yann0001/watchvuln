package grab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type seebugRoundTrip func(*http.Request) (*http.Response, error)

func (f seebugRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func seebugResponse(status int, typ, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {typ}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

const seebugRow = `<item>
	<title><![CDATA[示例公告 (CVE-2099-12345)]]></title>
	<link>/vuldb/ssvid-12345</link>
	<description>Ignored content</description>
	<level>10</level>
	<category>示例</category>
	<updated_date>2099-06-30 10:11:12</updated_date>
</item>`

func seebugFixture(rows string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Seebug 最新漏洞</title>` + rows + "</channel></rss>"
}

func TestSeebugOfflineRSS(t *testing.T) {
	s := NewSeebugCrawler().(*SeebugCrawler)
	calls := 0
	s.client.Transport = seebugRoundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		require.Equal(t, "https://www.seebug.org/rss/new", req.URL.String())
		require.Equal(t, http.MethodGet, req.Method)
		second := strings.NewReplacer("/vuldb/ssvid-12345", "https://www.seebug.org/vuldb/ssvid-12344",
			"(CVE-2099-12345)", "", "<level>10", "<level>5").Replace(seebugRow)
		return seebugResponse(200, "application/xml; charset=UTF-8", seebugFixture(seebugRow+second+seebugRow)), nil
	})
	items, err := s.GetUpdate(context.Background(), 3)
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	require.Len(t, items, 2)
	require.Equal(t, "SSV-12345", items[0].UniqueKey)
	require.Equal(t, "https://www.seebug.org/vuldb/ssvid-12345", items[0].From)
	require.Equal(t, "示例公告 (CVE-2099-12345)", items[0].Title)
	require.Equal(t, "CVE-2099-12345", items[0].CVE)
	require.Equal(t, "2099-06-30", items[0].Disclosure)
	require.Equal(t, High, items[0].Severity)
	require.Same(t, s, items[0].Creator)
	require.True(t, s.IsValuable(items[0]))
	require.Empty(t, items[0].Tags)
	require.Empty(t, items[0].Description)
	require.Equal(t, "SSV-12344", items[1].UniqueKey)
	require.Empty(t, items[1].CVE)
	require.False(t, s.IsValuable(items[1]))
}

func TestSeebugOfflineLevels(t *testing.T) {
	s := NewSeebugCrawler().(*SeebugCrawler)
	for level, want := range map[int]SeverityLevel{1: Low, 4: Low, 5: Medium, 7: Medium, 8: High, 10: High} {
		t.Run(fmt.Sprint(level), func(t *testing.T) {
			s.client.Transport = seebugRoundTrip(func(*http.Request) (*http.Response, error) {
				body := seebugFixture(strings.Replace(seebugRow, "<level>10", fmt.Sprintf("<level>%d", level), 1))
				return seebugResponse(200, "application/rss+xml", body), nil
			})
			items, err := s.GetUpdate(context.Background(), 1)
			require.NoError(t, err)
			require.Len(t, items, 1)
			require.Equal(t, want, items[0].Severity)
		})
	}
}

func TestSeebugOfflineRejectBadFeeds(t *testing.T) {
	badItem := func(old, replacement string) string {
		return seebugFixture(seebugRow + strings.Replace(seebugRow, old, replacement, 1))
	}
	for _, tc := range []struct {
		name            string
		status          int
		typ, body, want string
	}{
		{"challenge", 521, "text/html", "<script>private-value</script>", "HTTP 521"},
		{"verification", 200, "text/html", "<html>private-value</html>", "non-XML"},
		{"redirect", 302, "text/html", "private-value", "HTTP 302"},
		{"empty", 200, "application/xml", seebugFixture(""), "empty"},
		{"malformed", 200, "text/xml", "<rss><private-value>", "invalid"},
		{"wrong root", 200, "application/xml", "<html><channel>" + seebugRow + "</channel></html>", "invalid"},
		{"off-site", 200, "text/xml", badItem("/vuldb/", "https://private-value.invalid/vuldb/"), "link"},
		{"invalid ID", 200, "text/xml", badItem("ssvid-12345", "ssvid-12345/../private-value"), "link"},
		{"invalid level", 200, "text/xml", badItem("<level>10", "<level>11"), "severity"},
		{"zero level", 200, "text/xml", badItem("<level>10", "<level>0"), "severity"},
		{"invalid date", 200, "text/xml", badItem("2099-06-30", "private-value"), "date"},
		{"oversize", 200, "text/xml", seebugFixture(seebugRow) + strings.Repeat(" ", seebugMaxBody), "oversized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSeebugCrawler().(*SeebugCrawler)
			s.client.Transport = seebugRoundTrip(func(*http.Request) (*http.Response, error) {
				resp := seebugResponse(tc.status, tc.typ, tc.body)
				resp.Header.Set("Location", "https://private-value.invalid/")
				return resp, nil
			})
			items, err := s.GetUpdate(context.Background(), 3)
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "private-value")
			require.Empty(t, items)
		})
	}
}

func TestSeebugOfflineRequestErrors(t *testing.T) {
	s := NewSeebugCrawler().(*SeebugCrawler)
	s.client.Transport = seebugRoundTrip(func(req *http.Request) (*http.Response, error) {
		return nil, errors.New("private-value")
	})
	items, err := s.GetUpdate(context.Background(), 1)
	require.ErrorContains(t, err, "request failed")
	require.NotContains(t, err.Error(), "private-value")
	require.Empty(t, items)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = s.GetUpdate(ctx, 1)
	require.ErrorIs(t, err, context.Canceled)
}
