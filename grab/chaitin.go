package grab

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/imroc/req/v3"
	"github.com/kataras/golog"
	"github.com/zema1/watchvuln/util"
)

const chaitinPageSize = 15

var (
	chaitinKey      = regexp.MustCompile(`^CT-[0-9]+$`)
	chaitinDetailID = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
)

type ChaitinCrawler struct {
	client    *req.Client
	cveClient *http.Client
	log       *golog.Logger
}

func NewChaitinCrawler() Grabber {
	client := util.WrapApiClient(util.NewHttpClient())
	client.SetCommonHeader("Referer", "https://stack.chaitin.com/vuldb/index")
	client.SetCommonHeader("Origin", "https://stack.chaitin.com")

	c := &ChaitinCrawler{
		log:    golog.Child("[chaitin]"),
		client: client,
		// Never forward the feed client's headers or follow arbitrary redirects.
		cveClient: &http.Client{
			Timeout:       3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	return c
}

func (t *ChaitinCrawler) ProviderInfo() *Provider {
	return &Provider{
		Name:        "chaitin",
		DisplayName: "长亭漏洞库",
		Link:        "https://stack.chaitin.com/vuldb/index",
	}
}

func (t *ChaitinCrawler) GetUpdate(ctx context.Context, pageLimit int) ([]*VulnInfo, error) {
	var results []*VulnInfo
	seen := make(map[string]bool)
	// Keep pagination on the HTTPS endpoint. The upstream next link can be HTTP.
	const urlTpl = "https://stack.chaitin.com/api/v2/vuln/list/?limit=%d&offset=%d&search=CT-"
	for i := 0; i < pageLimit; i++ {
		offset := i * chaitinPageSize
		resp, err := t.client.R().SetContext(ctx).Get(fmt.Sprintf(urlTpl, chaitinPageSize, offset))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("chaitin HTTP %d", resp.StatusCode)
		}
		body := ChaitinResp{Code: -1}
		if resp.UnmarshalJson(&body) != nil || body.Code != 0 {
			return nil, fmt.Errorf("chaitin invalid API response on page %d", i+1)
		}
		n := len(body.Data.List)
		if n == 0 || n != min(chaitinPageSize, body.Data.Count-offset) {
			return nil, fmt.Errorf("chaitin empty or inconsistent page %d", i+1)
		}
		start := len(results)
		for _, d := range body.Data.List {
			key := strings.TrimSpace(d.CtId)
			var cveID string
			if d.CveId != nil {
				cveID = strings.ToUpper(strings.TrimSpace(*d.CveId))
				if !cveIDRegexp.MatchString(cveID) {
					cveID = ""
				}
			}
			title := strings.TrimSpace(d.Title)
			if alt := strings.TrimSpace(d.TitleEN); alt != "" && (title == "" || strings.EqualFold(title, cveID)) {
				title = alt
			}
			if title == "" {
				title = cveID
			}
			if !chaitinKey.MatchString(key) || !chaitinDetailID.MatchString(d.Id) || title == "" {
				return nil, fmt.Errorf("chaitin invalid identifier or title on page %d", i+1)
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			var severity SeverityLevel
			switch strings.ToLower(strings.TrimSpace(d.Severity)) {
			case "low":
				severity = Low
			case "medium":
				severity = Medium
			case "high":
				severity = High
			case "critical":
				severity = Critical
			}

			var disclosureDate string
			if d.DisclosureDate != nil {
				if date, err := time.Parse(time.DateOnly, strings.TrimSpace(*d.DisclosureDate)); err == nil {
					disclosureDate = date.Format(time.DateOnly)
				}
			}
			if disclosureDate == "" && !d.CreatedAt.IsZero() {
				disclosureDate = d.CreatedAt.Format(time.DateOnly)
			}
			if disclosureDate == "" {
				return nil, fmt.Errorf("chaitin missing disclosure and creation dates on page %d", i+1)
			}
			var refs []string
			if d.References != nil {
				for _, line := range strings.Split(*d.References, "\n") {
					if ref := strings.TrimSpace(line); ref != "" {
						refs = append(refs, ref)
					}
				}
			}
			info := &VulnInfo{
				UniqueKey:       key,
				SourceCreatedAt: d.CreatedAt,
				Title:           title,
				Description:     chaitinSummary(d.Summary, d.SummaryEN),
				CVSS3Base:       chaitinBaseScore(d.CVSS3),
				Severity:        severity,
				CVE:             cveID,
				Disclosure:      disclosureDate,
				References:      refs,
				From:            "https://stack.chaitin.com/vuldb/detail/" + d.Id,
				Creator:         t,
			}
			results = append(results, info)
		}
		// Advisories sharing a disclosure date can overlap across offsets.
		// Keep the bounded page walk, even if all keys on one page were seen.
		if len(results) == start {
			t.log.Warnf("page %d has no distinct CT keys", i+1)
		}
		if offset+n == body.Data.Count {
			break
		}
	}

	t.log.Debugf("got %d vulns from chaitin api", len(results))
	return results, nil
}

func (t *ChaitinCrawler) IsValuable(info *VulnInfo) bool {
	return info.Severity == High || info.Severity == Critical
}

type ChaitinResp struct {
	Msg  string `json:"msg"`
	Data struct {
		Count    int         `json:"count"`
		Next     string      `json:"next"`
		Previous interface{} `json:"previous"`
		List     []struct {
			Id             string          `json:"id"`
			Title          string          `json:"title"`
			TitleEN        string          `json:"title_en"`
			Summary        string          `json:"summary"`
			SummaryEN      string          `json:"summary_en"`
			CVSS3          json.RawMessage `json:"cvss3"`
			Severity       string          `json:"severity"`
			CtId           string          `json:"ct_id"`
			CveId          *string         `json:"cve_id"`
			References     *string         `json:"references"`
			DisclosureDate *string         `json:"disclosure_date"`
			CreatedAt      time.Time       `json:"created_at"`
			UpdatedAt      time.Time       `json:"updated_at"`
		} `json:"list"`
	} `json:"data"`
	Code int `json:"code"`
}

func ContainsChinese(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}
