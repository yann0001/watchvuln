package grab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/kataras/golog"
)

const (
	avdSite     = "https://avd.aliyun.com"
	avdPageSize = 20
	avdMaxBody  = 2 << 20
)

var (
	cveIDRegexp = regexp.MustCompile(`^CVE-\d+-\d+$`)
	avdIDRegexp = regexp.MustCompile(`^AVD-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$`)
)

type AVDCrawler struct {
	client *http.Client
}

func NewAVDCrawler() Grabber {
	return &AVDCrawler{client: &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (*AVDCrawler) ProviderInfo() *Provider {
	return &Provider{Name: "aliyun-avd", DisplayName: "阿里云漏洞库", Link: avdSite + "/vulns/high-risk"}
}

func (*AVDCrawler) IsValuable(info *VulnInfo) bool {
	return info.Severity == High || info.Severity == Critical
}

type avdItem struct {
	ID       string          `json:"avd_id"`
	CVE      string          `json:"cve_id"`
	Title    string          `json:"display_title"`
	TitleCN  string          `json:"title_cn"`
	TitleEN  string          `json:"title_en"`
	Release  json.RawMessage `json:"release_time"`
	Severity string          `json:"severity"`
}

type avdPage struct {
	Page       int       `json:"page"`
	Size       int       `json:"size"`
	TotalPages int       `json:"total_pages"`
	Items      []avdItem `json:"items"`
}

func (a *AVDCrawler) GetUpdate(ctx context.Context, limit int) ([]*VulnInfo, error) {
	var results []*VulnInfo
	seen := make(map[string]bool)
	for page := 1; page <= limit; page++ {
		data, err := a.fetchPage(ctx, page)
		if err != nil {
			// Never print a response body, a redirect URL or any request headers.
			golog.Warnf("[aliyun-avd] page %d: %v", page, err)
			return nil, err
		}
		start := len(results)
		for _, row := range data.Items {
			item, err := a.convert(row)
			if err != nil {
				golog.Warnf("[aliyun-avd] page %d: %v", page, err)
				return nil, err
			}
			if !seen[item.UniqueKey] {
				seen[item.UniqueKey] = true
				results = append(results, item)
			}
		}
		if len(results) == start {
			return nil, errors.New("AVD repeated page")
		}
		if page == data.TotalPages {
			break
		}
	}
	return results, nil
}

func (a *AVDCrawler) fetchPage(ctx context.Context, page int) (*avdPage, error) {
	endpoint := fmt.Sprintf("%s/api/v1/vulns/high-risk?page=%d&size=%d", avdSite, page, avdPageSize)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "WatchVuln/2.7 (advisory notifications)")
	resp, err := a.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("AVD request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("AVD HTTP %d", resp.StatusCode)
	}
	typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if typ != "application/json" {
		return nil, errors.New("AVD expected JSON, received a non-JSON response (possible verification page)")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, avdMaxBody+1))
	if err != nil || len(body) > avdMaxBody {
		return nil, errors.New("AVD unreadable or oversized response")
	}
	var result struct {
		Code json.RawMessage `json:"code"`
		Data avdPage         `json:"data"`
	}
	if err = json.Unmarshal(body, &result); err != nil {
		return nil, errors.New("AVD invalid JSON schema")
	}
	switch strings.Trim(string(result.Code), `"`) {
	case "0", "200", "OK", "SUCCESS":
	default:
		return nil, errors.New("AVD unsuccessful API response")
	}
	d := &result.Data
	if d.Page != page || d.TotalPages < page || d.Size <= 0 || d.Size > avdPageSize || len(d.Items) == 0 || len(d.Items) > d.Size || (page < d.TotalPages && len(d.Items) < d.Size) {
		return nil, errors.New("AVD empty or inconsistent page")
	}
	return d, nil
}

func (a *AVDCrawler) convert(row avdItem) (*VulnInfo, error) {
	id := strings.TrimSpace(row.ID)
	title := strings.TrimSpace(row.Title)
	if title == "" {
		title = strings.TrimSpace(row.TitleCN)
	}
	if title == "" {
		title = strings.TrimSpace(row.TitleEN)
	}
	if !avdIDRegexp.MatchString(id) || title == "" {
		return nil, errors.New("AVD missing identifier or title")
	}
	var level SeverityLevel
	switch strings.ToLower(strings.TrimSpace(row.Severity)) {
	case "critical", "严重":
		level = Critical
	case "high", "important", "高危":
		level = High
	case "medium", "moderate", "中危":
		level = Medium
	case "low", "低危":
		level = Low
	default:
		return nil, errors.New("AVD unrecognized severity")
	}
	cve := strings.ToUpper(strings.TrimSpace(row.CVE))
	if !cveIDRegexp.MatchString(cve) {
		cve = ""
	}
	date := avdDate(row.Release)
	if date == "" {
		return nil, errors.New("AVD missing or invalid disclosure date")
	}
	return &VulnInfo{UniqueKey: id, Title: title, CVE: cve, Severity: level, Disclosure: date, From: avdSite + "/vuln/" + id, Creator: a}, nil
}

func avdDate(raw json.RawMessage) string {
	s := string(bytes.Trim(raw, `"`))
	const dateLayout = "2006-01-02"
	for _, layout := range []string{dateLayout, "2006-01-02 15:04:05", time.RFC3339, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.Format(dateLayout)
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 && (len(s) == 10 || len(s) == 13) {
		if len(s) == 13 {
			n /= 1000
		}
		return time.Unix(n, 0).In(time.FixedZone("UTC+8", 8*3600)).Format(dateLayout)
	}
	return ""
}
