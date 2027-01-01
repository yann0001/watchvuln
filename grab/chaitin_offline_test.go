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

func TestChaitinOfflineAdvisoryDetails(t *testing.T) {
	const row = `{"id":"example","ct_id":"CT-123","title":"CVE-2099-12345","title_en":"Advisory title","summary":"  ","summary_en":" English summary ","severity":"high","cve_id":"CVE-2099-12345","disclosure_date":"2099-01-01","references":" https://a.invalid/a\r\n\nhttps://b.invalid/b \n","cvss3":{"AV":"N","AC":"H","PR":"L","UI":"N","S":"U","C":"H","I":"H","A":"L","MAV":"L"}}`
	c := chaitinFixture(t, 200, chaitinPage(2, row,
		`{"id":"example2","ct_id":"CT-2","summary":" 中文优先 ","summary_en":"English","cve_id":"CVE-2099-2222","severity":"critical","disclosure_date":"2099-01-01","cvss3":"unknown"}`))
	items, err := c.GetUpdate(context.Background(), 1)
	require.NoError(t, err)
	require.Len(t, items, 2)
	require.Equal(t, "Advisory title", items[0].Title)
	require.Equal(t, "English summary", items[0].Description)
	require.Equal(t, []string{"https://a.invalid/a", "https://b.invalid/b"}, items[0].References)
	require.Equal(t, "7.1", items[0].CVSS3Base)
	require.Equal(t, "CVE-2099-2222", items[1].Title)
	require.Equal(t, "中文优先", items[1].Description)
	require.Empty(t, items[1].CVSS3Base)
	require.Equal(t, Critical, items[1].Severity)
}

func TestChaitinOfflineBaseScore(t *testing.T) {
	const full = `{"AV":"N","AC":"L","PR":"N","UI":"N","S":"U","C":"H","I":"H","A":"H"}`
	changed := strings.Replace(full, `"S":"U"`, `"S":"C"`, 1)
	for _, tc := range []struct{ raw, want string }{
		{full, "9.8"},
		{changed, "10.0"},
		{strings.Replace(changed, `"PR":"N"`, `"PR":"H"`, 1), "9.1"},
		{strings.ReplaceAll(full, `"H"`, `"N"`), "0.0"},
		{strings.Replace(full, `"A":"H"`, `"A":"X"`, 1), ""},
		{strings.Replace(full, `"AV":"N",`, "", 1), ""},
		{strings.Replace(full, `"S":"U"`, `"S":"?"`, 1), ""},
		{`null`, ""}, {`{}`, ""}, {`[]`, ""},
	} {
		require.Equal(t, tc.want, chaitinBaseScore([]byte(tc.raw)), tc.raw)
	}
}

func TestChaitinOfflineMissingSummary(t *testing.T) {
	const id = "CVE-2099-12345"
	const record = `{"cveMetadata":{"cveId":"CVE-2099-12345","state":"PUBLISHED"},"containers":{"cna":{"descriptions":[{"lang":"en-US","value":" English "},{"lang":"zh-CN","value":" 中文 "}]}}}`
	c := NewChaitinCrawler().(*ChaitinCrawler)
	ctx := context.Background()
	for _, tc := range []struct {
		name, body, want string
		status           int
	}{
		{"published", record, "中文", 200},
		{"English", strings.Replace(record, "中文", "暂无描述", 1), "English", 200},
		{"mismatch", strings.Replace(record, id, "CVE-2099-4321", 1), "", 200},
		{"rejected", strings.Replace(record, "PUBLISHED", "REJECTED", 1), "", 200},
		{"oversize", record + strings.Repeat(" ", 1<<20), "", 200},
		{"redirect", record, "", 302},
		{"busy", record, "", 429},
		{"invalid", "<html>", "", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c.cveClient.Transport = avdRoundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				require.Equal(t, "https://cveawg.mitre.org/api/cve/"+id, r.URL.String())
				require.Empty(t, r.Header.Get("Referer"))
				_, bounded := r.Context().Deadline()
				require.True(t, bounded)
				resp := avdResponse(tc.status, "application/json", tc.body)
				resp.Header.Set("Location", "https://redirect.invalid")
				return resp, nil
			})
			v := &VulnInfo{CVE: id, Severity: Critical}
			c.EnrichDescription(ctx, v)
			require.Equal(t, 1, calls)
			require.Equal(t, tc.want, v.Description)
			require.Equal(t, Critical, v.Severity)
			if tc.want == "" {
				require.Empty(t, v.DescriptionURL)
			} else {
				require.Equal(t, "https://www.cve.org/CVERecord?id="+id, v.DescriptionURL)
			}
		})
	}
	c.cveClient.Transport = avdRoundTrip(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected lookup")
		return nil, nil
	})
	for _, v := range []*VulnInfo{{CVE: id, Description: "Already available"}, {CVE: id + "/../secret"}, {CVE: "CVE-1-2"}, {}} {
		c.EnrichDescription(ctx, v)
	}
}
