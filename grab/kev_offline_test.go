package grab

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type kevTransport func(*http.Request) (*http.Response, error)

func (rt kevTransport) RoundTrip(r *http.Request) (*http.Response, error) { return rt(r) }

func kevResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func kevRow(n int) string {
	return fmt.Sprintf(`{"cveID":"CVE-2099-%04d","dateAdded":"2099-12-16","vendorProject":"vendor","product":"product","vulnerabilityName":"example","shortDescription":"description","requiredAction":"update","notes":"https://example.org/a; ; https://example.org/b"}`, n)
}

func kevCatalog(rows ...string) string {
	return fmt.Sprintf(`{"catalogVersion":"2099.12.16","dateReleased":"2099-12-16T12:00:00Z","count":%d,"vulnerabilities":[%s]}`, len(rows), strings.Join(rows, ","))
}

func TestKEVOfflineCompleteSnapshot(t *testing.T) {
	c := NewKEVCrawler().(*KEVCrawler)
	rows := []string{strings.Replace(kevRow(9999), "2099-12-16", "2099-12-01", 1)}
	for i := 0; i < 22; i++ {
		rows = append(rows, kevRow(1000+i))
	}
	calls := 0
	c.client.GetClient().Transport = kevTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		require.Equal(t, KEVUrl, r.URL.String())
		require.Equal(t, http.MethodGet, r.Method)
		return kevResponse(200, kevCatalog(rows...)), nil
	})
	for _, limit := range []int{1, 3} {
		items, err := c.GetUpdate(context.Background(), limit)
		require.NoError(t, err)
		require.Len(t, items, len(rows))
		for i, item := range items[:22] {
			require.Equal(t, fmt.Sprintf("CVE-2099-%04d_KEV", 1000+i), item.UniqueKey)
			require.Equal(t, "2099-12-16", item.Disclosure)
			require.Same(t, c, item.Creator)
			require.True(t, c.IsValuable(item))
		}
		require.Equal(t, "CVE-2099-9999_KEV", items[22].UniqueKey)
		require.Equal(t, []string{"vendor", "product", "在野利用"}, items[0].Tags)
		require.Equal(t, []string{"https://example.org/a", "https://example.org/b"}, items[0].References)
		slices.Reverse(rows)
	}
	require.Equal(t, 2, calls)
}

func TestKEVOfflineRejectPartial(t *testing.T) {
	ok := kevRow(1000)
	other := kevRow(1001)
	for name, body := range map[string]string{
		"non-json":          "private-value",
		"empty":             kevCatalog(),
		"truncated":         strings.TrimSuffix(kevCatalog(ok), "}"),
		"count mismatch":    strings.Replace(kevCatalog(ok), `"count":1`, `"count":2`, 1),
		"duplicate":         kevCatalog(ok, ok),
		"bad id":            kevCatalog(ok, strings.Replace(other, "CVE-2099-1001", "private-value", 1)),
		"bad date":          kevCatalog(ok, strings.Replace(other, "2099-12-16", "2099-02-29", 1)),
		"missing title":     kevCatalog(ok, strings.Replace(other, "example", "", 1)),
		"malformed release": strings.Replace(kevCatalog(ok), "2099-12-16T12:00:00Z", "private-value", 1),
	} {
		t.Run(name, func(t *testing.T) {
			c := NewKEVCrawler().(*KEVCrawler)
			c.client.SetCommonRetryCount(0)
			c.client.GetClient().Transport = kevTransport(func(*http.Request) (*http.Response, error) {
				return kevResponse(200, body), nil
			})
			items, err := c.GetUpdate(context.Background(), 1)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private-value")
			require.Nil(t, items)
		})
	}
}

func TestKEVOfflineFinalAttempt(t *testing.T) {
	c := NewKEVCrawler().(*KEVCrawler)
	c.client.SetCommonRetryCount(1).SetCommonRetryFixedInterval(0)
	calls := 0
	c.client.GetClient().Transport = kevTransport(func(*http.Request) (*http.Response, error) {
		calls++
		if calls == 2 {
			return kevResponse(200, kevCatalog(kevRow(1000))), nil
		}
		return kevResponse(503, kevCatalog(kevRow(1001))), nil
	})
	items, err := c.GetUpdate(context.Background(), 1)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, "CVE-2099-1000_KEV", items[0].UniqueKey)
	items, err = c.GetUpdate(context.Background(), 1)
	require.Error(t, err)
	require.Nil(t, items)
	require.Equal(t, 4, calls)
}
