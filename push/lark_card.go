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
	var source string
	var chaitin bool
	if v.Creator != nil {
		if provider := v.Creator.ProviderInfo(); provider != nil {
			source = strings.TrimSpace(provider.DisplayName)
			chaitin = provider.Name == "chaitin"
		}
	}
	if chaitin && title == "漏洞通告" && cve != "" && larkCVE.FindString(cve) == cve {
		title, cve = cve, ""
	}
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
	if chaitin {
		addField("长亭评级", string(v.Severity))
		if v.CVSS3Base != "" {
			addField("CVSS v3 基础分", v.CVSS3Base+" / 10")
		}
		if cve == "" {
			addField("长亭编号", v.UniqueKey)
		}
	}
	addField("漏洞编号", cve)
	addField("披露日期", v.Disclosure)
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

	label, summary := "风险摘要", ""
	if chaitin {
		label, summary = "漏洞描述", cardText(v.Description, 520)
		if summary == "" {
			summary = "暂未获取到漏洞描述，请查看长亭原文或参考资料。"
		} else if v.DescriptionURL != "" {
			label = "漏洞描述（来自 CVE 记录）"
		}
	} else {
		summary = cardSummary(v.Description)
	}
	solution := cardText(v.Solutions, 140)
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
	section(label, summary)
	section("修复建议", solution)
	if tags := cardTags(v.Tags); tags != "" {
		card.Elements = append(card.Elements, &lark.MessageCardNote{
			Elements: []lark.MessageCardNoteElement{&lark.MessageCardPlainText{Content: tags}},
		})
	}

	addCardLinks(&card, v)
	if len(card.Elements) == 0 {
		card.Elements = append(card.Elements, &lark.MessageCardDiv{Text: &lark.MessageCardPlainText{Content: "WatchVuln 漏洞通知"}})
	}
	return card
}

func cardLink(raw string) *url.URL {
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

// Preserve feed order. Only label known destinations by type, never use
// arbitrary reference text as markup or as a button action.
func referenceLabel(u *url.URL) string {
	switch strings.ToLower(u.Hostname()) {
	case "github.com":
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) >= 4 {
			switch parts[2] {
			case "security":
				if parts[3] == "advisories" {
					return "安全公告"
				}
			case "commit":
				return "代码提交"
			case "releases":
				return "版本发布"
			case "issues":
				return "问题讨论"
			case "pull":
				return "变更请求"
			}
		}
	case "rustsec.org":
		return "RustSec 公告"
	case "crates.io":
		return "组件版本"
	}
	return "参考资料"
}

func addCardLinks(card *lark.MessageCard, v *grab.VulnInfo) {
	const maxButtons = 18
	var buttons []lark.MessageCardActionElement
	seen := make(map[string]bool)
	labels := make(map[string]int)
	add := func(raw, label string, kind lark.MessageCardButtonType) {
		u := cardLink(raw)
		if u == nil {
			return
		}
		link := u.String()
		if seen[link] {
			return
		}
		seen[link] = true
		if len(buttons) >= maxButtons {
			return
		}
		if label == "" {
			label = referenceLabel(u)
		}
		labels[label]++
		if labels[label] > 1 {
			label = fmt.Sprintf("%s %d", label, labels[label])
		}
		buttons = append(buttons, &lark.MessageCardEmbedButton{
			Text: &lark.MessageCardPlainText{Content: label}, Type: kind.Ptr(), URL: &link,
		})
	}
	add(v.From, "查看原文", lark.MessageCardButtonTypePrimary)
	add(v.DescriptionURL, "CVE 记录", lark.MessageCardButtonTypeDefault)
	for _, link := range v.References {
		add(link, "", lark.MessageCardButtonTypeDefault)
	}
	for _, link := range v.GithubSearch {
		add(link, "开源检索", lark.MessageCardButtonTypeDefault)
	}

	// Limit rows to three controls. Check the SDK's actual JSON size, including
	// escaped URLs, reserving space for the overflow note and signed envelope.
	base := len(card.Elements)
	for len(buttons) > 0 {
		card.Elements = card.Elements[:base]
		for row := range slices.Chunk(buttons, 3) {
			card.Elements = append(card.Elements, &lark.MessageCardAction{
				Layout: lark.MessageCardActionLayoutFlow.Ptr(), Actions: row,
			})
		}
		if body, err := card.JSON(); err == nil && len(body) <= 18*1024 {
			break
		}
		card.Elements = card.Elements[:base]
		buttons = buttons[:len(buttons)-1]
	}
	if extra := len(seen) - len(buttons); extra > 0 {
		card.Elements = append(card.Elements, &lark.MessageCardNote{
			Elements: []lark.MessageCardNoteElement{&lark.MessageCardPlainText{
				Content: fmt.Sprintf("另有 %d 条链接未展开，请查阅原文。", extra),
			}},
		})
	}
}
