package grab

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/imroc/req/v3"
	"github.com/kataras/golog"
	"github.com/pkg/errors"
	"github.com/zema1/watchvuln/util"
	"strings"
	"time"
)

const OSCSPageSize = 10

type OSCSCrawler struct {
	client *req.Client
	log    *golog.Logger
}

func NewOSCSCrawler() Grabber {
	client := util.WrapApiClient(util.NewHttpClient())
	client.SetCommonHeader("Referer", "https://www.oscs1024.com/cm")
	client.SetCommonHeader("Origin", "https://www.oscs1024.com")
	c := &OSCSCrawler{
		client: client,
		log:    golog.Child("[oscs]"),
	}
	return c
}

func (t *OSCSCrawler) ProviderInfo() *Provider {
	return &Provider{
		Name:        "oscs",
		DisplayName: "OSCS开源安全情报预警",
		Link:        "https://www.oscs1024.com/cm",
	}
}

func (t *OSCSCrawler) GetUpdate(ctx context.Context, pageLimit int) ([]*VulnInfo, error) {
	items, _, err := t.GetUpdateWithLatest(ctx, pageLimit)
	return items, err
}

// GetUpdateWithLatest uses the list's public_time, even for entries whose
// detail is unavailable. The disclosure date in a detail has different semantics.
func (t *OSCSCrawler) GetUpdateWithLatest(ctx context.Context, pageLimit int) ([]*VulnInfo, time.Time, error) {
	var latest time.Time
	var results []*VulnInfo
	for page := 1; page <= pageLimit; page++ {
		body, err := t.listPage(ctx, page)
		if err != nil {
			return nil, time.Time{}, err
		}
		for _, d := range body.Data.Data {
			if d == nil || d.Mps == "" {
				continue
			}
			if pub, err := time.Parse(time.RFC3339, d.PublicTime); err == nil && pub.After(latest) && !pub.After(time.Now().Add(5*time.Minute)) {
				latest = pub
			}
			var tags []string
			if d.IsPush == 1 {
				tags = append(tags, "发布预警")
			}
			eventType := "公开漏洞"
			switch d.IntelligenceType {
			case 1:
				eventType = "公开漏洞"
			case 2:
				eventType = "墨菲安全独家"
			case 3:
				eventType = "投毒情报"
			}
			tags = append(tags, eventType)
			info, err := t.parseSingleVuln(ctx, d.Mps)
			if err != nil {
				if ctx.Err() != nil {
					return nil, time.Time{}, ctx.Err()
				}
				t.log.Warn("OSCS detail unavailable")
				continue
			}
			info.Tags = tags
			results = append(results, info)
		}
		if page*OSCSPageSize >= body.Data.Total {
			break
		}
	}
	if len(results) == 0 {
		return nil, time.Time{}, errors.New("OSCS returned no usable details")
	}
	return results, latest, nil
}

func (t *OSCSCrawler) listPage(ctx context.Context, page int) (*oscsListResp, error) {
	resp, err := t.client.R().SetContext(ctx).
		SetBodyBytes(t.buildListBody(page, OSCSPageSize)).
		Post("https://www.oscs1024.com/oscs/v1/intelligence/list")
	if err != nil {
		return nil, err
	}
	var body oscsListResp
	if resp.StatusCode != 200 || resp.UnmarshalJson(&body) != nil || body.Code != 200 || !body.Success ||
		body.Data.Total <= 0 || len(body.Data.Data) == 0 {
		return nil, errors.New("invalid OSCS list response")
	}
	return &body, nil
}

func (t *OSCSCrawler) IsValuable(info *VulnInfo) bool {
	// 仅有预警的 或高危严重的
	if info.Severity != Critical && info.Severity != High {
		return false
	}
	for _, tag := range info.Tags {
		if tag == "发布预警" {
			return true
		}
	}
	return false
}

func (t *OSCSCrawler) parseSingleVuln(ctx context.Context, mps string) (*VulnInfo, error) {
	resp, err := t.client.R().
		SetContext(ctx).
		SetBody(map[string]string{"vuln_no": mps}).
		Post("https://www.oscs1024.com/oscs/v1/vdb/info")
	if err != nil {
		return nil, err
	}
	var respBody oscsDetailResp
	if err = resp.UnmarshalJson(&respBody); err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 || respBody.Code != 200 || !respBody.Success || len(respBody.Data) == 0 || respBody.Data[0] == nil || respBody.Data[0].VulnNo != mps {
		return nil, errors.New("invalid OSCS detail response")
	}
	data := respBody.Data[0]
	severity := Low
	switch data.Level {
	case "Critical":
		severity = Critical
	case "High":
		severity = High
	case "Medium":
		severity = Medium
	case "Low":
		severity = Low
	}
	disclosure := time.UnixMilli(int64(data.PublishTime)).Format("2006-01-02")
	refs := make([]string, 0, len(data.References))
	for _, ref := range data.References {
		refs = append(refs, ref.Url)
	}

	// oscs 的修复方式是根据版本自动生成的没什么价值
	info := &VulnInfo{
		UniqueKey:   data.VulnNo,
		Title:       data.VulnTitle,
		Description: data.Description,
		Severity:    severity,
		CVE:         data.CveId,
		Disclosure:  disclosure,
		References:  refs,
		Tags:        nil,
		Solutions:   t.buildSolution(data.SoulutionData),
		From:        "https://www.oscs1024.com/hd/" + data.VulnNo,
		Creator:     t,
	}
	return info, nil
}

func (t *OSCSCrawler) buildSolution(solution []string) string {
	var builder strings.Builder
	for i, s := range solution {
		builder.WriteString(fmt.Sprintf("%d. %s\n", i+1, s))
	}
	return builder.String()
}

func (t *OSCSCrawler) buildListBody(page, size int) []byte {
	m := map[string]interface{}{
		"page":     page,
		"per_page": size,
	}
	data, _ := json.Marshal(m)
	return data
}

type oscsListResp struct {
	Data struct {
		Total int `json:"total"`
		Data  []*struct {
			Project          []interface{} `json:"project"`
			Id               string        `json:"id"`
			Title            string        `json:"title"`
			Url              string        `json:"url"`
			Mps              string        `json:"mps"`
			IntelligenceType int           `json:"intelligence_type"`
			PublicTime       string        `json:"public_time"`
			IsPush           int           `json:"is_push"`
			IsPoc            int           `json:"is_poc"`
			IsExp            int           `json:"is_exp"`
			Level            string        `json:"level"`
			CreatedAt        time.Time     `json:"created_at"`
			UpdatedAt        time.Time     `json:"updated_at"`
			IsSubscribe      int           `json:"is_subscribe"`
		} `json:"data"`
	} `json:"data"`
	Success bool   `json:"success"`
	Code    int    `json:"code"`
	Time    int    `json:"time"`
	Info    string `json:"info"`
}
type oscsDetailResp struct {
	Data []*struct {
		AttackVector           string        `json:"attack_vector"`
		CvssVector             string        `json:"cvss_vector"`
		Exp                    bool          `json:"exp"`
		ExploitRequirementCost string        `json:"exploit_requirement_cost"`
		Exploitability         string        `json:"exploitability"`
		ScopeInfluence         string        `json:"scope_influence"`
		Source                 string        `json:"source"`
		VulnType               string        `json:"vuln_type"`
		CvssScore              float64       `json:"cvss_score"`
		CveId                  string        `json:"cve_id"`
		VulnCveId              string        `json:"vuln_cve_id"`
		CnvdId                 string        `json:"cnvd_id"`
		IsOrigin               bool          `json:"is_origin"`
		Languages              []interface{} `json:"languages"`
		Description            string        `json:"description"`
		Effect                 []struct {
			AffectedAllVersion bool          `json:"affected_all_version"`
			AffectedVersion    string        `json:"affected_version"`
			EffectId           int           `json:"effect_id"`
			JavaQnList         []interface{} `json:"java_qn_list"`
			MinFixedVersion    string        `json:"min_fixed_version"`
			Name               string        `json:"name"`
			Solutions          []struct {
				Compatibility int    `json:"compatibility"`
				Description   string `json:"description"`
				Type          string `json:"type"`
			} `json:"solutions"`
		} `json:"effect"`
		Influence   int    `json:"influence"`
		Level       string `json:"level"`
		Patch       string `json:"patch"`
		Poc         bool   `json:"poc"`
		PublishTime int64  `json:"publish_time"`
		References  []struct {
			Name string `json:"name"`
			Url  string `json:"url"`
		} `json:"references"`
		SuggestLevel    string        `json:"suggest_level"`
		VulnSuggest     string        `json:"vuln_suggest"`
		Title           string        `json:"title"`
		Troubleshooting []string      `json:"troubleshooting"`
		VulnTitle       string        `json:"vuln_title"`
		VulnCodeUsage   []interface{} `json:"vuln_code_usage"`
		VulnNo          string        `json:"vuln_no"`
		SoulutionData   []string      `json:"soulution_data"`
	} `json:"data"`
	Success bool   `json:"success"`
	Code    int    `json:"code"`
	Time    int    `json:"time"`
	Info    string `json:"info"`
}
