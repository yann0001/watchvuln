package grab

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/kataras/golog"
)

const (
	seebugSite    = "https://www.seebug.org"
	seebugFeed    = seebugSite + "/rss/new"
	seebugMaxBody = 2 << 20
)

var (
	seebugLink = regexp.MustCompile(`^(?:https://www\.seebug\.org)?/vuldb/ssvid-([1-9][0-9]*)$`)
	seebugCVE  = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,}\b`)
)

type SeebugCrawler struct {
	client *http.Client
}

func NewSeebugCrawler() Grabber {
	return &SeebugCrawler{client: &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (*SeebugCrawler) ProviderInfo() *Provider {
	return &Provider{Name: "seebug", DisplayName: "Seebug 漏洞平台", Link: seebugSite}
}

func (*SeebugCrawler) IsValuable(info *VulnInfo) bool {
	return info.Severity == High || info.Severity == Critical
}

// Seebug publishes a single snapshot of the latest advisories without pagination.
func (s *SeebugCrawler) GetUpdate(ctx context.Context, pageLimit int) ([]*VulnInfo, error) {
	if pageLimit <= 0 {
		return nil, nil
	}
	items, err := s.fetchFeed(ctx)
	if err != nil {
		// Controller logs hide upstream errors. Only log our sanitized diagnostics.
		golog.Warnf("[seebug] %v", err)
	}
	return items, err
}

func (s *SeebugCrawler) fetchFeed(ctx context.Context) ([]*VulnInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, seebugFeed, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rss+xml, application/xml, text/xml")
	req.Header.Set("User-Agent", "WatchVuln/2.7 (advisory notifications)")
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("Seebug RSS request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Seebug RSS HTTP %d", resp.StatusCode)
	}
	typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch typ {
	case "application/rss+xml", "application/xml", "text/xml":
	default:
		return nil, errors.New("Seebug expected RSS, received a non-XML response (possible verification page)")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, seebugMaxBody+1))
	if err != nil || len(body) > seebugMaxBody {
		return nil, errors.New("Seebug unreadable or oversized RSS response")
	}
	var feed struct {
		XMLName xml.Name     `xml:"rss"`
		Items   []seebugItem `xml:"channel>item"`
	}
	if xml.Unmarshal(body, &feed) != nil || len(feed.Items) == 0 {
		return nil, errors.New("Seebug invalid or empty RSS feed")
	}
	seen := make(map[string]bool)
	items := make([]*VulnInfo, 0, len(feed.Items))
	for i, row := range feed.Items {
		item, err := s.convert(row)
		if err != nil {
			// A malformed baseline must not turn into a burst of new alerts next run.
			return nil, fmt.Errorf("Seebug RSS item %d: %w", i+1, err)
		}
		if !seen[item.UniqueKey] {
			items = append(items, item)
			seen[item.UniqueKey] = true
		}
	}
	return items, nil
}

type seebugItem struct {
	Title   string `xml:"title"`
	Link    string `xml:"link"`
	Level   int    `xml:"level"`
	Updated string `xml:"updated_date"`
}

func (s *SeebugCrawler) convert(row seebugItem) (*VulnInfo, error) {
	id := seebugLink.FindStringSubmatch(strings.TrimSpace(row.Link))
	title := strings.TrimSpace(row.Title)
	if id == nil || title == "" {
		return nil, errors.New("missing title or invalid advisory link")
	}
	// Seebug uses its own 1–10 scale, including 10 in the high band.
	// https://www.seebug.org/help/vul
	var severity SeverityLevel
	switch {
	case row.Level < 1 || row.Level > 10:
		return nil, errors.New("invalid severity")
	case row.Level >= 8:
		severity = High
	case row.Level >= 5:
		severity = Medium
	default:
		severity = Low
	}
	date, err := time.Parse("2006-01-02 15:04:05", strings.TrimSpace(row.Updated))
	if err != nil {
		return nil, errors.New("invalid update date")
	}
	// Keep the previous list's stable SSV key, URL and calendar-day format.
	return &VulnInfo{
		UniqueKey:  "SSV-" + id[1],
		Title:      title,
		Severity:   severity,
		CVE:        strings.ToUpper(seebugCVE.FindString(title)),
		Disclosure: date.Format("2006-01-02"),
		From:       seebugSite + "/vuldb/ssvid-" + id[1],
		Creator:    s,
	}, nil
}
