package grab

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"io"
	"math/bits"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
)

var venusSummaryPath = regexp.MustCompile(`^/u/cms/www/[0-9]{6}/[a-zA-Z0-9_-]{1,80}\.png$`)

// The new summary is a PNG. Treat it as optional metadata: never infer a
// rating from the score or from incidental mentions of risk in the text.
func (v *VenustechCrawler) imageSeverity(ctx context.Context, doc *goquery.Document) SeverityLevel {
	src, _ := doc.Find(".news-content.ctn .news_text img").First().Attr("src")
	path := strings.TrimPrefix(strings.TrimSpace(src), venustechSite)
	if !venusSummaryPath.MatchString(path) {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, venustechSite+path, nil)
	if err != nil {
		return ""
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	const limit = 512 << 10
	if resp.StatusCode != http.StatusOK || resp.ContentLength > limit {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit {
		return ""
	}
	return venusPNGSeverity(body)
}

func venusPNGSeverity(body []byte) SeverityLevel {
	cfg, err := png.DecodeConfig(bytes.NewReader(body))
	if err != nil || cfg.Width < 400 || cfg.Width > 1600 || cfg.Height < 160 || cfg.Height > 960 {
		return ""
	}
	img, err := png.Decode(bytes.NewReader(body))
	if err != nil {
		return ""
	}
	label, value := venusCells(img)
	return venusMatch(label, value)
}

// The advisory table has seven rows. Locate the grid by its continuous
// horizontal and vertical rules, independently of pixel size and margins.
func venusCells(img image.Image) (venusMark, venusMark) {
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	ink := func(x, y int) int {
		_, g, _, a := img.At(x, y).RGBA()
		if a < 0xf000 {
			return 0
		}
		return max(0, 205-int(g>>8))
	}
	rules := func(n, span int, vertical bool) []int {
		var lines []int
		prev := -2
		for i := 0; i < n; i++ {
			count := 0
			for j := 0; j < span; j++ {
				x, y := j, i
				if vertical {
					x, y = i, h/2-span/2+j
				}
				if ink(x, y) > 85 {
					count++
				}
			}
			if count*10 >= span*8 {
				if i > prev+1 {
					lines = append(lines, i)
				}
				prev = i
			}
		}
		return lines
	}
	rows, cols := rules(h, w, false), rules(w, h/3, true)
	if len(rows) != 8 || len(cols) != 5 {
		return venusMark{}, venusMark{}
	}
	field := func(col, chars int) venusMark {
		cell := image.Rect(cols[col], rows[3], cols[col+1], rows[4])
		if cell.Dx() < 40 || cell.Dy() < 16 {
			return venusMark{}
		}
		cell = cell.Inset(4)
		box := image.Rectangle{}
		for y := cell.Min.Y; y < cell.Max.Y; y++ {
			for x := cell.Min.X; x < cell.Max.X; x++ {
				if ink(x, y) > 65 {
					box = box.Union(image.Rect(x, y, x+1, y+1))
				}
			}
		}
		if box.Dy() < 9 || box.Dy() > 48 || box.Dx() < chars*box.Dy()*8/10 || box.Dx() > chars*box.Dy()*14/10 {
			return venusMark{}
		}
		return venusPrint(box, ink)
	}
	return field(2, 4), field(3, 2)
}

// Each bit records above-average ink density in a normalized text cell.
func venusPrint(box image.Rectangle, ink func(int, int) int) venusMark {
	const width, height = 16, 8
	var pixels [width * height]int
	sum := 0
	for y := 0; y < box.Dy(); y++ {
		for x := 0; x < box.Dx(); x++ {
			d := ink(box.Min.X+x, box.Min.Y+y)
			for dy := y * height; dy < (y+1)*height; dy++ {
				for dx := x * width; dx < (x+1)*width; dx++ {
					pixels[(dy/box.Dy())*width+dx/box.Dx()] += d
				}
			}
			sum += d
		}
	}
	var mark venusMark
	for i, p := range pixels {
		if p > sum {
			x, y := i%width, i/width
			mark[x/8] |= 1 << ((7-y)*8 + x%8)
		}
	}
	return mark
}

// Each half is an 8x8 ink mask. Check the two characters separately:
// 中危 and 高危 share their last character. Reject unfamiliar fonts and
// layouts instead of assigning a risk level based on a partial match.
type venusMark [2]uint64

func (m venusMark) matches(tolerance int, patterns ...venusMark) bool {
	for _, p := range patterns {
		if bits.OnesCount64(m[0]^p[0]) <= tolerance && bits.OnesCount64(m[1]^p[1]) <= tolerance {
			return true
		}
	}
	return false
}

func venusMatch(label, value venusMark) SeverityLevel {
	// Reference masks from the public summary tables, including the small
	// and large renderings of 漏洞等级. A different header invalidates the row.
	if !label.matches(12,
		venusMark{0xe62eee0eeeae6e89, 0x600fd7407f60ce04},
		venusMark{0x660e66266e6f6f89, 0x400f57507f24c604},
		venusMark{0x00aee217eeef679d, 0x05c722d67f6fe004},
		venusMark{0x00eeee0fcece0f89, 0x046f34963f6ee204},
		venusMark{0x00abaee6aeffbf00, 0x06c7f6c4f4eec204},
		venusMark{0x00afee17666f7fbd, 0x052732d676646624}) {
		return ""
	}
	switch {
	case value.matches(9, // 高危
		venusMark{0x08ff7e3cfebcbc40, 0x3c22fe7a4a6a8a79},
		venusMark{0x7f3c7e3c7f3d3d61, 0x3c22ff7a4a4a8af9},
		venusMark{0xff3c7e3cffbdbd41, 0x3c22fe7a4a4a8af8},
		venusMark{0x087f627e7f3d3d65, 0x3c22ff3a4aca8a79},
		venusMark{0x087e627e413d3565, 0x0422ff024a4aaa09}):
		return High
	case value.matches(9, // 严重
		venusMark{0x7f52327f01010101, 0x7eff7e7e5a7e7eff},
		venusMark{0xff4220fe02020001, 0x7eff7e7e5a7e7eff},
		venusMark{0x3c4a7a7e02010101, 0xfe7efefefe1afefe},
		venusMark{0x1c5a387e01010101, 0x7efed2feda5a7eff},
		venusMark{0x3c5e38fe03010101, 0x10fededed2fefefe}):
		return Critical
	default:
		return ""
	}
}
