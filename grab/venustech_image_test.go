package grab

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"
)

// Synthetic table, with each sample bit expanded to a block of pixels.
// No external images or network calls are needed for these tests.
func testVenusSummary(t *testing.T, label, value venusMark) []byte {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, 640, 280))
	draw.Draw(img, img.Bounds(), image.White, image.Point{}, draw.Src)
	for y := 0; y <= 7; y++ {
		draw.Draw(img, image.Rect(0, y*39+2, 640, y*39+4), image.Black, image.Point{}, draw.Src)
	}
	for x := 0; x <= 4; x++ {
		draw.Draw(img, image.Rect(x*159+1, 0, x*159+3, 280), image.Black, image.Point{}, draw.Src)
	}
	for i, mark := range []venusMark{label, value} {
		scale := 4 - i*2
		for y := 0; y < 16; y++ {
			for x := 0; x < 16*scale; x++ {
				col := x / scale
				if mark[col/8]&(1<<((7-y/2)*8+col%8)) != 0 {
					img.SetGray(364+160*i+x, 131+y, color.Gray{Y: 0})
				}
			}
		}
	}
	var out bytes.Buffer
	require.NoError(t, png.Encode(&out, img))
	return out.Bytes()
}

func TestVenustechOfflineImage(t *testing.T) {
	label := venusMark{0x00aee217eeef679d, 0x05c722d67f6fe004}
	high := venusMark{0x087f627e7fbdbd61, 0x3c22ff7a4aca8a79}
	critical := venusMark{0x7f52167e00010101, 0x7efe7e7e5a527efe}
	require.Equal(t, High, venusPNGSeverity(testVenusSummary(t, label, high)))
	require.Equal(t, Critical, venusPNGSeverity(testVenusSummary(t, label, critical)))
	require.Empty(t, venusPNGSeverity(testVenusSummary(t, venusMark{}, high)))
	require.Empty(t, venusPNGSeverity(testVenusSummary(t, label, venusMark{})))
	// A shared suffix 危 cannot determine the severity by itself.
	require.Empty(t, venusMatch(label, venusMark{0x18187e5a5a7e1818, high[1]}))
	require.Empty(t, venusMatch(label, venusMark{0x24f42436262e4272, high[1]}))
	require.Empty(t, venusPNGSeverity([]byte("<html>error</html>")))
	var oversize bytes.Buffer
	require.NoError(t, png.Encode(&oversize, image.NewGray(image.Rect(0, 0, 1601, 200))))
	require.Empty(t, venusPNGSeverity(oversize.Bytes()))
}

func TestVenustechOfflineImageRequest(t *testing.T) {
	const local = "/u/cms/www/202612/test.png"
	v := NewVenustechCrawler().(*VenustechCrawler)
	requests := 0
	var body []byte
	v.client.Transport = venustechRoundTrip(func(r *http.Request) (*http.Response, error) {
		requests++
		require.Equal(t, venustechSite+local, r.URL.String())
		_, bounded := r.Context().Deadline()
		require.True(t, bounded)
		if body == nil {
			return nil, context.DeadlineExceeded
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})
	load := func(path string) SeverityLevel {
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(strings.Replace(venustechArticle, "/summary.png", path, 1)))
		require.NoError(t, err)
		return v.imageSeverity(t.Context(), doc)
	}
	for _, path := range []string{"https://example.com" + local, "//example.com" + local, local + "?query=1", "/u/cms/www/202612/../test.png"} {
		require.Empty(t, load(path))
	}
	require.Zero(t, requests)
	require.Empty(t, load(local))
	body = make([]byte, (512<<10)+1)
	require.Empty(t, load(local))
	body = testVenusSummary(t, venusMark{0x00aee217eeef679d, 0x05c722d67f6fe004}, venusMark{0x087f627e7f3d3d65, 0x3c22ff3a4aca8a79})
	require.Equal(t, High, load(venustechSite+local))
	require.Equal(t, 3, requests)
}
