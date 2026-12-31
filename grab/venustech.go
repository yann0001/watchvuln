package grab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/kataras/golog"
)

const venustechSite = "https://www.venustech.com.cn"

var (
	venustechPath  = regexp.MustCompile("^/new_type/aqtg/[0-9]{8}/([0-9]+)\\.html$")
	venustechCVE   = regexp.MustCompile("(?i)\\bCVE-[0-9]{4}-[0-9]{4,}\\b")
	venustechLevel = regexp.MustCompile("^(?:漏洞等级|风险等级|等级)[:：](严重|超危|高危|中危|低危)$")
)

type VenustechCrawler struct {
	client *http.Client
}

func NewVenustechCrawler() Grabber {
	return &VenustechCrawler{client: &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (v *VenustechCrawler) ProviderInfo() *Provider {
	return &Provider{
		Name:        "venustech",
		DisplayName: "启明星辰漏洞通告",
		Link:        venustechSite + "/new_type/aqtg/",
	}
}

func (v *VenustechCrawler) IsValuable(info *VulnInfo) bool {
	return info.Severity == High || info.Severity == Critical
}

func (v *VenustechCrawler) GetUpdate(ctx context.Context, pageLimit int) ([]*VulnInfo, error) {
	// Bound an entire baseline even if every optional image times out.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	var items []*VulnInfo
	seen := make(map[string]bool)
	for page := 1; page <= pageLimit; page++ {
		endpoint := v.ProviderInfo().Link
		if page > 1 {
			endpoint += fmt.Sprintf("index_%d.html", page)
		}
		doc, err := v.fetch(ctx, endpoint)
		if err != nil {
			golog.Warnf("[venustech] list page %d: %v", page, err)
			return nil, err
		}
		links := doc.Find(".main-inner-bt > ul > li > a")
		if links.Length() == 0 || links.Length() > 64 {
			return nil, errors.New("venustech missing or oversized advisory list")
		}
		candidates := 0
		start := len(items)
		for i := 0; i < links.Length(); i++ {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			link := links.Eq(i)
			// Exclude monthly or quarterly multi-advisory summaries.
			if strings.Contains(link.Text(), "多个安全漏洞") {
				continue
			}
			href, _ := link.Attr("href")
			path := strings.TrimPrefix(strings.TrimSpace(href), venustechSite)
			match := venustechPath.FindStringSubmatch(path)
			if match == nil {
				candidates++
				if page == 1 && pageLimit > 1 {
					return nil, errors.New("venustech incomplete initial list")
				}
				golog.Warnf("[venustech] page %d: unexpected advisory link", page)
				continue
			}
			// Keep the original filename-based key, even if a title or CVE changes.
			key := match[1] + "_venustech"
			if seen[key] {
				continue
			}
			seen[key] = true
			candidates++
			source := venustechSite + path
			detail, err := v.fetch(ctx, source)
			if err != nil {
				golog.Warnf("[venustech] article %s: %v", match[1], err)
				return nil, err
			}
			item, err := parseVenustechAdvisory(detail)
			if err != nil {
				golog.Warnf("[venustech] article %s: %v", match[1], err)
				// Never skip an entry during initial seeding that could be
				// mistaken for a fresh advisory on the next one-page poll.
				if page == 1 && pageLimit > 1 {
					return nil, errors.New("venustech incomplete initial detail")
				}
				continue
			}
			if item.Severity == "" {
				item.Severity = v.imageSeverity(ctx, detail)
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			item.UniqueKey, item.From, item.Creator = key, source, v
			items = append(items, item)
		}
		if candidates > 0 && len(items) == start {
			return nil, fmt.Errorf("venustech no valid advisories on page %d", page)
		}
	}
	if len(items) == 0 {
		return nil, errors.New("venustech empty advisory result")
	}
	return items, nil
}

func (v *VenustechCrawler) fetch(ctx context.Context, endpoint string) (*goquery.Document, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "WatchVuln/2.7 (advisory notifications)")
	resp, err := v.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("venustech request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("venustech HTTP %d", resp.StatusCode)
	}
	if typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); typ != "text/html" {
		return nil, errors.New("venustech expected HTML")
	}
	const limit = 2 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit {
		return nil, errors.New("venustech unreadable or oversized response")
	}
	return goquery.NewDocumentFromReader(bytes.NewReader(body))
}

func parseVenustechAdvisory(doc *goquery.Document) (*VulnInfo, error) {
	content := doc.Find(".news-content.ctn").First()
	info := &VulnInfo{}
	title := strings.TrimSpace(content.Find("h3").First().Text())
	info.Title = strings.TrimSpace(strings.TrimPrefix(title, "【漏洞通告】"))
	date := strings.TrimSpace(content.Find(".news-time").First().Text())
	if _, err := time.Parse(time.DateOnly, date); err == nil {
		info.Disclosure = date
	}

	table := content.Find("table").First()
	labels := strings.Join(strings.Fields(table.Text()), "")
	if strings.Contains(labels, "漏洞名称") || strings.Contains(labels, "漏洞等级") || strings.Contains(labels, "CVEID") {
		parseVenustechTable(info, table)
		content.Find("h3").Each(func(_ int, h *goquery.Selection) {
			if strings.Contains(h.Text(), "参考链接") {
				h.NextUntil("h2,h3").Each(func(_ int, s *goquery.Selection) {
					addVenustechReference(info, s)
				})
			}
		})
	} else {
		// New articles embed the summary table as an image with no alt text.
		// Prefer an explicit rating in the text over the image.
		parseVenustechOverview(info, content.Find(".news_text"))
		if info.Disclosure == "" {
			return nil, errors.New("missing or invalid publication date")
		}
	}
	if info.Title == "" || info.Description == "" {
		return nil, errors.New("missing advisory title or overview")
	}
	if info.CVE == "" {
		info.CVE = strings.ToUpper(venustechCVE.FindString(info.Title))
	}
	return info, nil
}

func parseVenustechTable(info *VulnInfo, table *goquery.Selection) {
	table.Find("tr").Each(func(_ int, row *goquery.Selection) {
		cells := row.Find("td,th")
		for i := 0; i+1 < cells.Length(); i += 2 {
			label := strings.TrimRight(strings.Join(strings.Fields(cells.Eq(i).Text()), ""), "：:")
			value := strings.TrimSpace(cells.Eq(i + 1).Text())
			switch label {
			case "漏洞名称":
				if value != "" {
					info.Title = value
				}
			case "CVEID", "CVE编号":
				info.CVE = strings.ToUpper(venustechCVE.FindString(value))
			case "发现时间":
				if _, err := time.Parse(time.DateOnly, value); err == nil {
					info.Disclosure = value
				}
			case "漏洞等级", "等级", "风险等级":
				info.Severity = venustechSeverity(value)
			}
		}
	})
	info.Description = strings.TrimSpace(table.NextUntil("h2,h3").Text())
}

func parseVenustechOverview(info *VulnInfo, body *goquery.Selection) {
	var lines []string
	var overview, references bool
	body.Find("p,h2,h3,h4,section,.news_text > strong").Each(func(_ int, s *goquery.Selection) {
		text := strings.TrimSpace(s.Text())
		if text == "" || s.Find("p,h2,h3,h4,section").Length() != 0 {
			return
		}
		label := strings.Join(strings.Fields(text), "")
		switch {
		case strings.HasSuffix(label, "漏洞概述"):
			overview = true
		case strings.HasPrefix(label, "二、"), strings.HasPrefix(label, "二."), label == "影响范围":
			overview = false
		case strings.HasSuffix(label, "参考链接"):
			overview, references = false, true
		case references:
			addVenustechReference(info, s)
		case overview:
			if match := venustechLevel.FindStringSubmatch(label); match != nil {
				info.Severity = venustechSeverity(match[1])
			} else {
				lines = append(lines, text)
			}
		}
	})
	info.Description = strings.Join(lines, "\n")
}

func venustechSeverity(level string) SeverityLevel {
	switch level {
	case "严重", "超危":
		return Critical
	case "高危":
		return High
	case "中危":
		return Medium
	case "低危":
		return Low
	default:
		return ""
	}
}

func addVenustechReference(info *VulnInfo, s *goquery.Selection) {
	ref, ok := s.Find("a").First().Attr("href")
	if !ok {
		ref = s.Text()
	}
	ref = strings.TrimSpace(ref)
	u, err := url.Parse(ref)
	if err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && u.User == nil {
		info.References = append(info.References, ref)
	}
}
