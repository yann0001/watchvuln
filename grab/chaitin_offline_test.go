package grab

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func chaitinFixture(t *testing.T, status int, pages ...string) *ChaitinCrawler {
	t.Helper()
	c := NewChaitinCrawler().(*ChaitinCrawler)
	page := 0
	c.client.GetClient().Transport = avdRoundTrip(func(r *http.Request) (*http.Response, error) {
		require.Less(t, page, len(pages))
		require.Equal(t, fmt.Sprintf("https://stack.chaitin.com/api/v2/vuln/list/?limit=15&offset=%d&search=CT-", page*15), r.URL.String())
		body := pages[page]
		page++
		return avdResponse(status, "application/json", body), nil
	})
	return c
}

const chaitinRowFixture = `{"id":"item-1","ct_id":"CT-1","title":"English title","summary":"中文摘要","severity":"HIGH","cve_id":" cve-2026-12345 ","disclosure_date":"2026-12-01","created_at":"2026-12-03T01:02:03+08:00"}`

func chaitinPage(count int, rows ...string) string {
	return fmt.Sprintf(`{"code":0,"data":{"count":%d,"list":[%s]}}`, count, strings.Join(rows, ","))
}

func TestChaitinOfflineLanguageAndSeverity(t *testing.T) {
	c := chaitinFixture(t, 200, chaitinPage(5,
		chaitinRowFixture,
		`{"id":"item-2","ct_id":"CT-2","title_en":"English only","severity":"critical","created_at":"2026-12-04T01:02:03+08:00"}`,
		`{"id":"item-3","ct_id":"CT-3","title":"中文标题","severity":"medium","disclosure_date":"2026-12-05"}`,
		`{"id":"item-4","ct_id":"CT-4","title":"中文标题","severity":"low","disclosure_date":"2026-12-05"}`,
		`{"id":"item-5","ct_id":"CT-5","title":"Other","severity":"unknown","disclosure_date":"2026-12-05"}`))
	items, err := c.GetUpdate(context.Background(), 3)
	require.NoError(t, err)
	require.Len(t, items, 5)
	require.Equal(t, "CT-1", items[0].UniqueKey)
	require.False(t, items[0].SourceCreatedAt.IsZero())
	require.Equal(t, "CVE-2026-12345", items[0].CVE)
	require.Equal(t, "https://stack.chaitin.com/vuldb/detail/item-1", items[0].From)
	require.Equal(t, "中文摘要", items[0].Description)
	require.Equal(t, "2026-12-01", items[0].Disclosure)
	require.Equal(t, "English only", items[1].Title)
	require.Equal(t, "2026-12-04", items[1].Disclosure)
	require.Empty(t, items[1].CVE)
	for i, expected := range []SeverityLevel{High, Critical, Medium, Low, ""} {
		require.Equal(t, expected, items[i].Severity)
		require.Same(t, c, items[i].Creator)
		require.Equal(t, i < 2, c.IsValuable(items[i]))
	}
}

func TestChaitinOfflinePageOverlap(t *testing.T) {
	var rows []string
	for i := 1; i <= 16; i++ {
		rows = append(rows, strings.Replace(chaitinRowFixture, "CT-1", fmt.Sprintf("CT-%d", i), 1))
	}
	full := chaitinPage(32, rows[:15]...)
	c := chaitinFixture(t, 200, full, full, chaitinPage(32, rows[14:]...))
	items, err := c.GetUpdate(context.Background(), 3)
	require.NoError(t, err)
	require.Len(t, items, 16)
	require.Equal(t, "CT-16", items[15].UniqueKey)
	// The same CVE can have multiple CT records. Cross-source suppression
	// happens only in the controller, after all CT records have been stored.
	require.Equal(t, items[0].CVE, items[15].CVE)
}

func TestChaitinOfflineRejectBadPages(t *testing.T) {
	valid := chaitinPage(1, chaitinRowFixture)
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"http", 403, valid},
		{"html", 200, "<html>private-value</html>"},
		{"empty", 200, chaitinPage(0)},
		{"truncated", 200, chaitinPage(15, chaitinRowFixture)},
		{"missing code", 200, strings.Replace(valid, `"code":0,`, "", 1)},
		{"error code", 200, strings.Replace(valid, `"code":0`, `"code":403`, 1)},
		{"bad key", 200, strings.Replace(valid, "CT-1", "private-value", 1)},
		{"bad link", 200, strings.Replace(valid, "item-1", "../private-value", 1)},
		{"missing date", 200, chaitinPage(1, `{"id":"item-1","title":"test","ct_id":"CT-1"}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := chaitinFixture(t, tc.status, tc.body)
			items, err := c.GetUpdate(context.Background(), 1)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private-value")
			require.Empty(t, items)
		})
	}
}
