package grab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/imroc/req/v3"
	"github.com/kataras/golog"
	"github.com/zema1/watchvuln/util"
)

const (
	KEVUrl     = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	kevSite    = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
	kevMaxBody = 16 << 20
)

// https://github.com/cisagov/kev-data/blob/main/known_exploited_vulnerabilities_schema.json
var kevID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

type KEVCrawler struct {
	client *req.Client
}

func NewKEVCrawler() Grabber {
	client := util.NewHttpClient().SetCommonHeader("Referer", kevSite)
	return &KEVCrawler{client: client}
}

// KEV is one complete snapshot. A page limit or a date cursor would lose
// same-day additions, reordered entries and backdated corrections.
func (c *KEVCrawler) GetUpdate(ctx context.Context, _ int) ([]*VulnInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := c.client.R().SetContext(ctx).SetMaxResponseSize(kevMaxBody).
		AddRetryCondition(func(resp *req.Response, err error) bool {
			return err == nil && (resp.StatusCode != http.StatusOK || !json.Valid(resp.Bytes()))
		}).Get(KEVUrl)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("KEV request failed")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("KEV HTTP %d", resp.StatusCode)
	}
	// Retry conditions are not evaluated on the last attempt.
	items, err := c.parseCatalog(resp.Bytes())
	if err != nil {
		golog.Warnf("[KEV] %v", err)
	}
	return items, err
}

func (c *KEVCrawler) parseCatalog(body []byte) ([]*VulnInfo, error) {
	var result kevResp
	if json.Unmarshal(body, &result) != nil || strings.TrimSpace(result.CatalogVersion) == "" || result.DateReleased.IsZero() {
		return nil, errors.New("KEV invalid catalog")
	}
	if result.Count <= 0 || result.Count != len(result.Vulnerabilities) {
		return nil, errors.New("KEV empty or incomplete catalog")
	}

	seen := make(map[string]bool, result.Count)
	items := make([]*VulnInfo, 0, result.Count)
	for i, row := range result.Vulnerabilities {
		cve := strings.TrimSpace(row.CveID)
		if !kevID.MatchString(cve) || seen[cve] {
			return nil, fmt.Errorf("KEV item %d: invalid or duplicate CVE", i+1)
		}
		seen[cve] = true
		added := strings.TrimSpace(row.DateAdded)
		if _, err := time.Parse(time.DateOnly, added); err != nil {
			return nil, fmt.Errorf("KEV item %d: invalid date added", i+1)
		}
		item := &VulnInfo{
			UniqueKey:   cve + "_KEV",
			Title:       strings.TrimSpace(row.VulnerabilityName),
			Description: strings.TrimSpace(row.ShortDescription),
			Severity:    Critical,
			CVE:         cve,
			Solutions:   strings.TrimSpace(row.RequiredAction),
			Disclosure:  added,
			From:        kevSite,
			Tags:        []string{strings.TrimSpace(row.VendorProject), strings.TrimSpace(row.Product), "在野利用"},
			Creator:     c,
		}
		if item.Title == "" || item.Description == "" || item.Solutions == "" || item.Tags[0] == "" || item.Tags[1] == "" {
			return nil, fmt.Errorf("KEV item %d: missing required fields", i+1)
		}
		for ref := range strings.SplitSeq(row.Notes, ";") {
			if ref = strings.TrimSpace(ref); ref != "" {
				item.References = append(item.References, ref)
			}
		}
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Disclosure == items[j].Disclosure {
			return items[i].CVE < items[j].CVE
		}
		return items[i].Disclosure > items[j].Disclosure
	})
	return items, nil
}

func (c *KEVCrawler) ProviderInfo() *Provider {
	return &Provider{
		Name:        "KEV",
		DisplayName: "Known Exploited Vulnerabilities Catalog",
		Link:        kevSite,
	}
}

func (c *KEVCrawler) IsValuable(info *VulnInfo) bool {
	return info.Severity == High || info.Severity == Critical
}

type kevResp struct {
	CatalogVersion  string    `json:"catalogVersion"`
	DateReleased    time.Time `json:"dateReleased"`
	Count           int       `json:"count"`
	Vulnerabilities []struct {
		CveID             string `json:"cveID"`
		VendorProject     string `json:"vendorProject"`
		Product           string `json:"product"`
		VulnerabilityName string `json:"vulnerabilityName"`
		DateAdded         string `json:"dateAdded"`
		ShortDescription  string `json:"shortDescription"`
		RequiredAction    string `json:"requiredAction"`
		Notes             string `json:"notes"`
	} `json:"vulnerabilities"`
}
