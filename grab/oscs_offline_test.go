package grab

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOSCSOfflineLatestListTime(t *testing.T) {
	g := NewOSCSCrawler().(*OSCSCrawler)
	calls := 0
	g.client.GetClient().Transport = avdRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		var body string
		switch calls {
		case 1:
			require.Equal(t, "/oscs/v1/intelligence/list", r.URL.Path)
			body = `{"code":200,"success":true,"data":{"total":11,"data":[null,
              {"mps":"MPS-1","public_time":"2020-03-15T10:00:00+08:00"},
              {"mps":"MPS-2","public_time":"2020-04-01T09:00:00+08:00"}]}}`
		case 2, 5:
			require.Equal(t, "/oscs/v1/vdb/info", r.URL.Path)
			body = `{"code":200,"success":true,"data":[{"vuln_no":"MPS-1","publish_time":1234567890000}]}`
		case 3:
			body = `{"code":200,"success":true,"data":[null]}`
		case 4:
			require.Equal(t, "/oscs/v1/intelligence/list", r.URL.Path)
			body = `{"code":200,"success":true,"data":{"total":11,"data":[{"mps":"MPS-1","public_time":"2099-01-01T00:00:00Z"}]}}`
		default:
			t.Fatal("unexpected page")
		}
		return avdResponse(200, "application/json", body), nil
	})
	items, latest, err := Fetch(context.Background(), g, 3)
	require.NoError(t, err)
	require.Equal(t, 5, calls)
	require.Len(t, items, 2)
	require.Equal(t, "2020-04-01T09:00:00+08:00", latest.Format(time.RFC3339))
	require.NotEqual(t, latest.Format(time.DateOnly), items[0].Disclosure)
}

func TestOSCSOfflineInvalidList(t *testing.T) {
	for _, body := range []string{`<html></html>`, `{"success":false,"code":200,"data":{"total":1,"data":[{}]}}`,
		`{"success":true,"code":200,"data":{"total":1,"data":[]}}`, `{"success":true,"code":200,"data":{"total":1,"data":[null]}}`} {
		g := NewOSCSCrawler().(*OSCSCrawler)
		g.client.GetClient().Transport = avdRoundTrip(func(*http.Request) (*http.Response, error) {
			return avdResponse(200, "application/json", body), nil
		})
		items, latest, err := Fetch(context.Background(), g, 1)
		require.Error(t, err)
		require.Empty(t, items)
		require.True(t, latest.IsZero())
	}
}
