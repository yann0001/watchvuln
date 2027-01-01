package grab

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strings"
)

var chaitinCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

func chaitinSummary(values ...string) string {
	for _, value := range values {
		s := strings.TrimSpace(value)
		switch strings.ToLower(s) {
		case "", "-", "暂无", "暂无描述", "n/a", "null":
			continue
		}
		return s
	}
	return ""
}

// EnrichDescription is best-effort. A missing translation or an unavailable
// CVE record must not suppress a new high-severity notification.
func (t *ChaitinCrawler) EnrichDescription(ctx context.Context, v *VulnInfo) {
	if chaitinSummary(v.Description) != "" || !chaitinCVE.MatchString(v.CVE) {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://cveawg.mitre.org/api/cve/"+v.CVE, nil)
	if err != nil {
		return
	}
	resp, err := t.cveClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	const maxBytes = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || len(body) > maxBytes {
		return
	}
	var record struct {
		CVEMetadata struct{ CVEID, State string }
		Containers  struct {
			CNA struct {
				Descriptions []struct{ Lang, Value string }
			}
		}
	}
	if json.Unmarshal(body, &record) != nil || record.CVEMetadata.CVEID != v.CVE || record.CVEMetadata.State != "PUBLISHED" {
		return
	}
	for _, lang := range []string{"zh", "en"} {
		for _, d := range record.Containers.CNA.Descriptions {
			base, _, _ := strings.Cut(strings.ToLower(d.Lang), "-")
			if s := chaitinSummary(d.Value); base == lang && s != "" {
				v.Description = s
				v.DescriptionURL = "https://www.cve.org/CVERecord?id=" + v.CVE
				return
			}
		}
	}
}

// FIRST CVSS v3.1 sections 7.1 and 7.4, Appendix A.
// https://www.first.org/cvss/v3.1/specification-document
// Only use complete base metrics. Never infer or override the source rating.
func chaitinBaseScore(raw json.RawMessage) string {
	var m struct{ AV, AC, PR, UI, S, C, I, A string }
	if json.Unmarshal(raw, &m) != nil || (m.S != "U" && m.S != "C") {
		return ""
	}
	av := map[string]float64{"N": .85, "A": .62, "L": .55, "P": .2}[m.AV]
	ac := map[string]float64{"L": .77, "H": .44}[m.AC]
	pr := map[string]float64{"N": .85, "L": .62, "H": .27}[m.PR]
	if m.S == "C" {
		pr = map[string]float64{"N": .85, "L": .68, "H": .5}[m.PR]
	}
	ui := map[string]float64{"N": .85, "R": .62}[m.UI]
	weights := map[string]float64{"N": 0, "L": .22, "H": .56}
	c, okC := weights[m.C]
	i, okI := weights[m.I]
	a, okA := weights[m.A]
	if av*ac*pr*ui == 0 || !okC || !okI || !okA {
		return ""
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	impact := 6.42 * iss
	if m.S == "C" {
		impact = 7.52*(iss-.029) - 3.25*math.Pow(iss-.02, 15)
	}
	if impact <= 0 {
		return "0.0"
	}
	score := impact + 8.22*av*ac*pr*ui
	if m.S == "C" {
		score *= 1.08
	}
	return fmt.Sprintf("%.1f", math.Ceil(math.Round(min(score, 10)*1e5)/1e4)/10)
}
