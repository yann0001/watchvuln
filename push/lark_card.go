package push

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	lark "github.com/larksuite/oapi-sdk-go/v2"
	"github.com/zema1/watchvuln/grab"
)

// Only constant section labels use Markdown. All feed content stays in native
// plain-text fields, so it cannot insert mentions, formatting or link targets.
func larkVulnCard(v *grab.VulnInfo) lark.MessageCard {
	color := map[grab.SeverityLevel]string{
		grab.Critical: "red", grab.High: "orange", grab.Medium: "yellow", grab.Low: "blue",
	}[v.Severity]
	title, cve := cardTitle(v.Title, v.CVE)
	if color == "" {
		color = "grey"
	} else {
		title = string(v.Severity) + " · " + title
	}
	wide := true
	card := lark.MessageCard{
		Config: &lark.MessageCardConfig{WideScreenMode: &wide},
		Header: &lark.MessageCardHeader{
			Template: &color, Title: &lark.MessageCardPlainText{Content: title},
		},
	}

	var fields []*lark.MessageCardField
	addField := func(label, value string) {
		if value = cardText(value, 48); value != "" {
			fields = append(fields, &lark.MessageCardField{
				IsShort: true, Text: &lark.MessageCardPlainText{Content: label + "\n" + value},
			})
		}
	}
	addField("漏洞编号", cve)
	addField("披露日期", v.Disclosure)
	source := ""
	if v.Creator != nil {
		if provider := v.Creator.ProviderInfo(); provider != nil {
			source = strings.TrimSpace(provider.DisplayName)
		}
	}
	if source == "" {
		if u := cardLink(v.From); u != nil {
			source = u.Hostname()
		}
	}
	addField("信息来源", source)
	var reasons []string
	for _, reason := range v.Reason {
		if strings.HasPrefix(reason, grab.ReasonTagUpdated+":") {
			reason = grab.ReasonTagUpdated // omit the full before/after arrays
		}
		reasons = append(reasons, reason)
	}
	addField("推送原因", strings.Join(reasons, "、"))
	if len(fields) > 0 {
		card.Elements = append(card.Elements, &lark.MessageCardDiv{Fields: fields})
	}

	summary, solution := cardSummary(v.Description), cardText(v.Solutions, 140)
	if len(fields) > 0 && (summary != "" || solution != "") {
		card.Elements = append(card.Elements, &lark.MessageCardHr{})
	}
	section := func(label, text string) {
		if text != "" {
			card.Elements = append(card.Elements,
				&lark.MessageCardMarkdown{Content: "**" + label + "**"},
				&lark.MessageCardDiv{Text: &lark.MessageCardPlainText{Content: text}})
		}
	}
	section("风险摘要", summary)
	section("修复建议", solution)
	if tags := cardTags(v.Tags); tags != "" {
		card.Elements = append(card.Elements, &lark.MessageCardNote{
			Elements: []lark.MessageCardNoteElement{&lark.MessageCardPlainText{Content: tags}},
		})
	}

	actions := &lark.MessageCardAction{Layout: lark.MessageCardActionLayoutFlow.Ptr()}
	seen := make(map[string]bool)
	addLink := func(label string, kind lark.MessageCardButtonType, links []string) {
		for _, raw := range links {
			if u := cardLink(raw); u != nil && !seen[u.String()] {
				link := u.String()
				seen[link] = true
				actions.Actions = append(actions.Actions, &lark.MessageCardEmbedButton{
					Text: &lark.MessageCardPlainText{Content: label}, Type: kind.Ptr(), URL: &link,
				})
				break
			}
		}
	}
	addLink("查看原文", lark.MessageCardButtonTypePrimary, []string{v.From})
	addLink("参考资料", lark.MessageCardButtonTypeDefault, v.References)
	addLink("开源检索", lark.MessageCardButtonTypeDefault, v.GithubSearch)
	if len(actions.Actions) > 0 {
		card.Elements = append(card.Elements, actions)
	}
	if len(card.Elements) == 0 {
		card.Elements = append(card.Elements, &lark.MessageCardDiv{Text: &lark.MessageCardPlainText{Content: "WatchVuln 漏洞通知"}})
	}
	return card
}

func cardLink(raw string) *url.URL {
	// Leave room for three links even when JSON escapes every ampersand.
	const maxLength = 512
	s := strings.TrimSpace(raw)
	if len(s) > maxLength || strings.ContainsAny(s, "\\<>") || strings.IndexFunc(s, unicode.IsSpace) >= 0 {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || len(u.String()) > maxLength {
		return nil
	}
	return u
}

func cardText(s string, limit int) string {
	s = strings.Join(strings.Fields(html.UnescapeString(s)), " ")
	r := []rune(s)
	if len(r) > limit {
		return string(r[:limit-1]) + "…"
	}
	return s
}

var larkCVE = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,}\b`)

func cardTitle(title, cve string) (string, string) {
	cve = strings.TrimSpace(cve)
	if cve == "" {
		cve = strings.ToUpper(larkCVE.FindString(title))
	}
	if cve != "" && len(larkCVE.FindString(cve)) == len(cve) {
		cve = strings.ToUpper(cve)
		title = larkCVE.ReplaceAllStringFunc(title, func(id string) string {
			if strings.EqualFold(id, cve) {
				return ""
			}
			return id
		})
		title = strings.Trim(strings.NewReplacer("()", "", "（）", "", "[]", "").Replace(title), " \t-—:：|·")
	}
	if title = cardText(title, 90); title == "" {
		title = "漏洞通告"
	}
	return title, cve
}

var (
	cardOutcome   = regexp.MustCompile(`拒绝服务|信息泄露|远程代码执行|服务中断|无法正常|崩溃`)
	cardImpact    = regexp.MustCompile(`导致|引发|造成|可实现|可使|可能使`)
	cardAdvice    = regexp.MustCompile(`建议|请及时|应尽快|修复版本|升级至|更新至`)
	cardMechanism = regexp.MustCompile(`源于|通过|构造|由于`)
)

// Quote a short sentence from the advisory, preferring consequences to
// implementation details or the product introduction.
func cardSummary(s string) string {
	const limit = 180
	best, score := s, 0
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '。' }) {
		technical := cardMechanism.MatchString(p)
		switch {
		case !technical && cardOutcome.MatchString(p):
			return cardText(strings.TrimSpace(p)+"。", limit)
		case score < 3 && !technical && cardImpact.MatchString(p):
			best, score = strings.TrimSpace(p)+"。", 3
		case score < 2 && cardAdvice.MatchString(p):
			best, score = strings.TrimSpace(p)+"。", 2
		case score < 1 && (strings.Contains(p, "漏洞") || cardImpact.MatchString(p) || cardOutcome.MatchString(p)):
			best, score = strings.TrimSpace(p)+"。", 1
		}
	}
	return cardText(best, limit)
}

func cardTags(tags []string) string {
	seen := make(map[string]bool)
	var shown []string
	for _, tag := range tags {
		tag = cardText(tag, 18)
		if tag == "" || seen[tag] {
			continue
		}
		seen[tag] = true
		shown = append(shown, tag)
	}
	priority := map[string]int{"远程代码执行": 4, "拒绝服务": 3, "信息泄露": 2, "影响千万级": 1}
	slices.SortStableFunc(shown, func(a, b string) int { return priority[b] - priority[a] })
	if extra := len(shown) - 4; extra > 0 {
		shown = append(shown[:4], fmt.Sprintf("+%d", extra))
	}
	return strings.Join(shown, "  ·  ")
}
