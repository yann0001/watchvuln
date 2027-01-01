package push

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	lark "github.com/larksuite/oapi-sdk-go/v2"
	"github.com/stretchr/testify/require"
	"github.com/zema1/watchvuln/grab"
)

func TestLarkCardAdvisory(t *testing.T) {
	v := &grab.VulnInfo{
		Title: "示例组件预览异常（CVE-2099-12345）", CVE: "CVE-2099-12345", Severity: grab.High,
		Disclosure: "2099-02-03", From: "https://advisories.example.invalid/notice/123",
		Reason: []string{grab.ReasonNewCreated},
		Tags: []string{"已验证", "拒绝服务", "类型异常", "细节公开", "影响千万级", "读取异常", "信息泄露",
			"远程代码执行", "操作系统", "关键漏洞", "重点关注", "重要漏洞", "影响广泛", "已验证", ""},
		Description: strings.Repeat("示例组件用于展示文档。", 60) + "\n该漏洞源于示例中的占位设置。该问题可能导致预览异常。后续说明。",
		Solutions:   "请升级至修复版本。",
	}
	card := larkVulnCard(v)
	require.Equal(t, "orange", *card.Header.Template)
	require.Equal(t, "高危 · 示例组件预览异常", card.Header.Title.Content)
	body, err := card.JSON()
	require.NoError(t, err)
	for _, value := range []string{"示例组件预览异常", v.CVE, v.Disclosure, grab.ReasonNewCreated, "该问题可能导致预览异常。", v.Solutions,
		"远程代码执行  ·  拒绝服务  ·  信息泄露  ·  影响千万级  ·  +9", "查看原文", v.From} {
		require.Equal(t, 1, strings.Count(body, value), "expected once: %s", value)
	}
	for _, omitted := range []string{"# ", "开源检索", "暂未找到", "展示文档", "占位设置", "后续说明", "已验证"} {
		require.NotContains(t, body, omitted)
	}
	fields := card.Elements[0].(*lark.MessageCardDiv).Fields
	require.Len(t, fields, 4)
	for _, field := range fields {
		require.True(t, field.IsShort)
		require.Equal(t, "plain_text", field.Text.Tag())
	}
	require.Equal(t, "信息来源\nadvisories.example.invalid", fields[2].Text.Text())
	require.Equal(t, "请升级至修复版本。", cardSummary("示例组件存在漏洞。请升级至修复版本。"))
	require.Equal(t, "用户可能无法正常预览。", cardSummary("示例组件存在漏洞。布局变化会引发异常。用户可能无法正常预览。"))
	require.Equal(t, "拒绝服务  ·  标签甲  ·  标签乙", cardTags([]string{"标签甲", "标签乙", "拒绝服务", "标签甲"}))
}

func TestLarkCardSafetyAndLimits(t *testing.T) {
	const link = "https://example.invalid/advisory"
	const untrusted = "<at id=all></at> **标题** [链接](bad)"
	v := &grab.VulnInfo{
		Title: untrusted + "&nbsp;(cve-2099-12345)", Description: untrusted, Tags: []string{untrusted},
		Reason: []string{"标签更新: before => after"}, From: link,
		References:   []string{"javascript:bad", "//example.invalid", link, "https://example.invalid/reference"},
		GithubSearch: []string{"https://example.invalid/search"},
	}
	card := larkVulnCard(v)
	require.Equal(t, untrusted, card.Header.Title.Content)
	fields := card.Elements[0].(*lark.MessageCardDiv).Fields
	require.Len(t, fields, 3)
	require.Equal(t, "漏洞编号\nCVE-2099-12345", fields[0].Text.Text())
	require.Equal(t, "推送原因\n标签更新", fields[2].Text.Text())
	for _, element := range card.Elements {
		switch e := element.(type) {
		case *lark.MessageCardMarkdown:
			require.Equal(t, "**风险摘要**", e.Content)
		case *lark.MessageCardDiv:
			if e.Text != nil {
				require.Equal(t, "plain_text", e.Text.Tag())
				require.Equal(t, untrusted, e.Text.Text())
			}
		}
	}
	actions := card.Elements[len(card.Elements)-1].(*lark.MessageCardAction).Actions
	require.Len(t, actions, 3)
	for i, expected := range []string{link, v.References[3], v.GithubSearch[0]} {
		require.Equal(t, expected, *actions[i].(*lark.MessageCardEmbedButton).URL)
	}

	for _, raw := range []string{"javascript:bad", "//example.invalid", "https://", "https://a@b.invalid", "http://x.invalid/a b", "http://x.invalid/<>", link + strings.Repeat("a", 512)} {
		require.Nil(t, cardLink(raw), raw)
	}
	empty := larkVulnCard(&grab.VulnInfo{Title: "简讯"})
	require.Equal(t, "grey", *empty.Header.Template)
	require.Len(t, empty.Elements, 1)
	huge := strings.Repeat("&", 2000)
	url := link + "?" + strings.Repeat("&", 475)
	large := larkVulnCard(&grab.VulnInfo{
		Title: huge, CVE: huge, Description: huge, Disclosure: huge, Solutions: huge, Reason: []string{huge},
		From: url, References: []string{url + "1"}, GithubSearch: []string{url + "2"},
		Tags: []string{"1" + huge, "2" + huge, "3" + huge, "4" + huge},
	})
	data, err := large.JSON()
	require.NoError(t, err)
	require.Less(t, len(data), 19*1024) // reserve space for the signed envelope
	require.Equal(t, "示例…", cardText("示例演示", 3))
	require.True(t, utf8.ValidString(cardSummary(strings.Repeat("文", 500))))
}

type larkTransport func(*http.Request) (*http.Response, error)

func (f larkTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type markdownRecorder struct{ title, body string }

func (p *markdownRecorder) PushText(string) error { return errors.New("unexpected text") }
func (p *markdownRecorder) PushMarkdown(title, body string) error {
	p.title, p.body = title, body
	return nil
}

// The SDK uses http.DefaultClient. Intercept it in this serial test so neither
// a real webhook nor a listening socket is required.
func TestLarkCardDelivery(t *testing.T) {
	original := http.DefaultClient
	t.Cleanup(func() { http.DefaultClient = original })
	const token = "synthetic-hook"
	bot := NewLark(&LarkConfig{AccessToken: "https://example.invalid/" + token, SignSecret: "fixture"})
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		wantError bool
	}{
		{"ok", 200, `{"code":0}`, false},
		{"legacy ok", 200, `{"StatusCode":0}`, false},
		{"denied", 200, `{"code":19001,"msg":"synthetic-hook"}`, true},
		{"legacy denied", 200, `{"StatusCode":19001}`, true},
		{"rate limited", 429, `{"code":0}`, true},
		{"missing code", 200, `{}`, true},
		{"null", 200, `null`, true},
		{"empty body", 200, "", true},
		{"transport", 0, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			http.DefaultClient = &http.Client{Transport: larkTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				defer req.Body.Close()
				var payload struct {
					MsgType         string `json:"msg_type"`
					Timestamp, Sign string
					Card            json.RawMessage
				}
				require.NoError(t, json.NewDecoder(req.Body).Decode(&payload))
				require.Equal(t, "interactive", payload.MsgType)
				require.NotEmpty(t, payload.Sign)
				require.NotEmpty(t, payload.Timestamp)
				require.Contains(t, string(payload.Card), "示例_组件")
				if tc.status == 0 {
					return nil, errors.New(token)
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			a, b := &markdownRecorder{}, &markdownRecorder{}
			v := &grab.VulnInfo{Title: "简讯", Description: "示例_组件"}
			err := PushVuln(MultiTextPusher(a, bot, b), v)
			require.Equal(t, 1, calls)
			require.Equal(t, "示例_组件", v.Description)
			require.Equal(t, v.Title, a.title)
			require.Contains(t, a.body, `示例\_组件`)
			require.Equal(t, a, b)
			if tc.wantError {
				require.Error(t, err)
				require.NotContains(t, err.Error(), token)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestLarkCardRiskColorsAndReferences(t *testing.T) {
	const id = "CVE-2099-12345"
	const source = "https://stack.chaitin.com/vuldb/detail/example"
	refs := []string{
		"https://crates.io/crates/example",
		"https://github.com/example/pkg/issues/1",
		"https://github.com/example/pkg/issues/2",
		"https://github.com/example/pkg/pull/3",
		"https://github.com/example/pkg/releases/tag/v1",
	}
	creator := grab.NewChaitinCrawler()
	for _, tc := range []struct {
		severity grab.SeverityLevel
		color    string
	}{
		{grab.Critical, "red"}, {grab.High, "orange"}, {grab.Medium, "yellow"}, {grab.Low, "blue"}, {"", "grey"},
	} {
		t.Run(tc.color, func(t *testing.T) {
			v := &grab.VulnInfo{
				Title: id, CVE: id, UniqueKey: "CT-123", Creator: creator, Severity: tc.severity,
				Description: "示例组件。完整描述中含有 <at id=all></at> 和 **文字**。", From: source,
				References: append(refs, refs[0], "  "+source+" ", "javascript:invalid"), GithubSearch: []string{refs[1]},
			}
			if tc.severity == grab.High {
				v.CVSS3Base = "7.1"
			}
			card := larkVulnCard(v)
			body, err := card.JSON()
			require.NoError(t, err)
			require.Contains(t, body, `"template":"`+tc.color+`"`)
			require.Equal(t, 1, strings.Count(body, id))
			require.NotContains(t, body, "漏洞通告")
			require.Contains(t, body, `长亭编号\nCT-123`)
			if tc.severity != "" {
				require.Equal(t, string(tc.severity)+" · "+id, card.Header.Title.Content)
				require.Contains(t, body, `长亭评级\n`+string(tc.severity))
			}
			if tc.severity == grab.High {
				require.Contains(t, body, `CVSS v3 基础分\n7.1 / 10`)
			} else {
				require.NotContains(t, body, "CVSS")
			}
			var links, labels []string
			var text string
			for _, el := range card.Elements {
				switch e := el.(type) {
				case *lark.MessageCardAction:
					require.Len(t, e.Actions, 3)
					for _, b := range e.Actions {
						button := b.(*lark.MessageCardEmbedButton)
						links = append(links, *button.URL)
						labels = append(labels, button.Text.Text())
					}
				case *lark.MessageCardDiv:
					if e.Text != nil {
						require.Equal(t, "plain_text", e.Text.Tag())
						text = e.Text.Text()
					}
				}
			}
			require.Equal(t, v.Description, text)
			require.Equal(t, append([]string{source}, refs...), links)
			require.Equal(t, []string{"查看原文", "组件版本", "问题讨论", "问题讨论 2", "变更请求", "版本发布"}, labels)
		})
	}
}

func TestLarkCardDescriptionAndLimits(t *testing.T) {
	v := &grab.VulnInfo{Title: "Example", Creator: grab.NewChaitinCrawler(), From: "https://example.invalid/item", Severity: grab.High}
	card := larkVulnCard(v)
	body, err := card.JSON()
	require.NoError(t, err)
	require.Contains(t, body, "暂未获取到漏洞描述")
	v.DescriptionURL = "https://www.cve.org/CVERecord?id=CVE-2099-12345"
	v.Description = "Published description"
	v.References = []string{v.DescriptionURL, "https://github.com/test/pkg/commit/1", "https://github.com/test/pkg/security/advisories/example", "https://rustsec.org/advisories/example.html"}
	card = larkVulnCard(v)
	body, err = card.JSON()
	require.NoError(t, err)
	for _, needle := range []string{v.Description, v.DescriptionURL, "来自 CVE 记录", "安全公告", "代码提交", "RustSec 公告"} {
		require.Equal(t, 1, strings.Count(body, needle), needle)
	}
	v.Description = strings.Repeat("&", 1000)
	for i := 0; i < 40; i++ {
		v.References = append(v.References, "https://example.invalid/?"+strings.Repeat("&", 430)+strings.Repeat("a", i))
	}
	card = larkVulnCard(v)
	body, err = card.JSON()
	require.NoError(t, err)
	require.Less(t, len(body), 19*1024)
	require.Contains(t, body, "条链接未展开")
	require.Contains(t, body, v.From)
	require.Contains(t, body, v.DescriptionURL)
}
