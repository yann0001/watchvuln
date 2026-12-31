package grab

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestVenustech(t *testing.T) {
	assert := require.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*300)
	defer cancel()

	grab := NewVenustechCrawler()
	vulns, err := grab.GetUpdate(ctx, 2)
	assert.Nil(err)

	count := 0
	for _, v := range vulns {
		t.Logf("get vuln info %s", v)
		count++
		assert.NotEmpty(v.UniqueKey)
		assert.NotEmpty(v.Description)
		assert.NotEmpty(v.Title)
		assert.NotEmpty(v.From)
	}
	assert.Greater(count, 0)
}

const venustechList = `<div class="main-inner-bt"><ul class="safetyList">
<li><a href="/new_type/aqtg/20000102/234.html">【漏洞通告】示例</a></li>
<li><a href="https://www.venustech.com.cn/new_type/aqtg/20000102/234.html">重复</a></li>
<li><a href="/new_type/aqtg/20000102/235.html">多个安全漏洞</a></li>
</ul></div>`

const venustechArticle = `<div class="news-content ctn">
<h3 class="news-title">【漏洞通告】示例（CVE-2000-1234、CVE-2000-1235）</h3>
发布时间 <span class="news-time">2000-01-02</span>
<div class="news_text">
<p><strong><span>一、漏洞概述</span></strong></p>
<p><img src="/summary.png" alt=""></p><p><br></p>
<p>例行说明。</p><p>请关注高危风险。</p>
<p><strong>二、影响范围</strong></p><p>不应写入概要</p>
<p>三、安全措施</p><p>3.4 参考链接</p>
<p>https://example.com/a</p><p><a href="https://example.com/b">链接</a></p>
<p><a href="javascript:void(0)">忽略</a></p>
<div><a href="/previous">上一篇</a></div>
</div></div>`

type venustechRoundTrip func(*http.Request) (*http.Response, error)

func (f venustechRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func venustechMock(t *testing.T, list, article string, status int) *VenustechCrawler {
	t.Helper()
	v := NewVenustechCrawler().(*VenustechCrawler)
	v.client.Transport = venustechRoundTrip(func(r *http.Request) (*http.Response, error) {
		require.Equal(t, http.MethodGet, r.Method)
		require.Equal(t, "https", r.URL.Scheme)
		require.Equal(t, "www.venustech.com.cn", r.URL.Host)
		body, code := list, http.StatusOK
		switch r.URL.Path {
		case "/new_type/aqtg/", "/new_type/aqtg/index_2.html":
		case "/new_type/aqtg/20000102/234.html":
			body, code = article, status
		default:
			t.Fatalf("unexpected request to %s", r.URL.Path)
		}
		return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	return v
}

func TestVenustechOfflineOverview(t *testing.T) {
	v := venustechMock(t, venustechList, venustechArticle, http.StatusOK)
	items, err := v.GetUpdate(context.Background(), 2)
	require.NoError(t, err)
	require.Len(t, items, 1)
	item := items[0]
	require.Same(t, v, item.Creator)
	require.Equal(t, "234_venustech", item.UniqueKey)
	require.Equal(t, venustechSite+"/new_type/aqtg/20000102/234.html", item.From)
	require.Equal(t, "示例（CVE-2000-1234、CVE-2000-1235）", item.Title)
	require.Equal(t, "CVE-2000-1234", item.CVE)
	require.Equal(t, "2000-01-02", item.Disclosure)
	require.Equal(t, "例行说明。\n请关注高危风险。", item.Description)
	require.Equal(t, []string{"https://example.com/a", "https://example.com/b"}, item.References)
	require.Empty(t, item.Severity)
	require.False(t, v.IsValuable(item))
}

func TestVenustechOfflineExplicitLevel(t *testing.T) {
	body := strings.Replace(venustechArticle, "例行说明。", "漏洞等级：高危", 1)
	v := venustechMock(t, venustechList, body, http.StatusOK)
	items, err := v.GetUpdate(context.Background(), 1)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, High, items[0].Severity)
	require.True(t, v.IsValuable(items[0]))
}

func TestVenustechOfflineLegacyTable(t *testing.T) {
	const body = `<div class="news-content ctn"><h3>【漏洞通告】旧标题</h3>
<div><table><tbody>
<tr><th>漏洞名称</th><td>旧版通告</td><th>CVE&nbsp;ID</th><td>CVE-2000-1111、CVE-2000-2222</td></tr>
<tr><td>发现时间</td><td>2000-01-01</td></tr>
<tr><td>等级</td><td>高危</td></tr>
</tbody></table>
<section>原有概述</section><h3>影响范围</h3><section>省略</section>
<h3>参考链接</h3><section>https://example.com/legacy</section></div></div>`
	v := venustechMock(t, venustechList, body, http.StatusOK)
	items, err := v.GetUpdate(context.Background(), 1)
	require.NoError(t, err)
	require.Len(t, items, 1)
	item := items[0]
	require.Equal(t, "234_venustech", item.UniqueKey)
	require.Equal(t, "旧版通告", item.Title)
	require.Equal(t, "CVE-2000-1111", item.CVE)
	require.Equal(t, "2000-01-01", item.Disclosure)
	require.Equal(t, "原有概述", item.Description)
	require.Equal(t, []string{"https://example.com/legacy"}, item.References)
	require.Equal(t, High, item.Severity)
	require.True(t, v.IsValuable(item))
}

func TestVenustechOfflineRejectEmpty(t *testing.T) {
	for _, tc := range []struct {
		name, list, article string
		status              int
	}{
		{"no list", "<body>private-value</body>", venustechArticle, 200},
		{"offsite", strings.ReplaceAll(venustechList, "/new_type", "//example.net/new_type"), venustechArticle, 200},
		{"forbidden", venustechList, "private-value", 403},
		{"oversized", venustechList, venustechArticle + strings.Repeat(" ", 2<<20), 200},
		{"no article", venustechList, "<body>private-value</body>", 200},
		{"invalid date", venustechList, strings.Replace(venustechArticle, "2000-01-02", "invalid", 1), 200},
		{"missing overview", venustechList, strings.Replace(venustechArticle, "一、漏洞概述", "unknown", 1), 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := venustechMock(t, tc.list, tc.article, tc.status)
			items, err := v.GetUpdate(context.Background(), 1)
			require.Error(t, err)
			require.Empty(t, items)
			require.NotContains(t, err.Error(), "private-value")
		})
	}
}

func TestVenustechOfflineBareHeading(t *testing.T) {
	body := strings.Replace(venustechArticle, "<p><strong><span>一、漏洞概述</span></strong></p>", "<strong><span>一、漏洞概述</span></strong>", 1)
	v := venustechMock(t, venustechList, body, 200)
	items, err := v.GetUpdate(t.Context(), 1)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, "例行说明。\n请关注高危风险。", items[0].Description)
}

func TestVenustechOfflinePartialBaseline(t *testing.T) {
	list := strings.Replace(venustechList, "重复</a>", "重复</a></li><li><a href='/new_type/aqtg/changed.html'>通告</a>", 1)
	v := venustechMock(t, list, venustechArticle, 200)
	items, err := v.GetUpdate(t.Context(), 3)
	require.Error(t, err)
	require.Empty(t, items)
}
