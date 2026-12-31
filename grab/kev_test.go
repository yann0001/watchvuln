package grab

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestKEV(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	items, err := NewKEVCrawler().GetUpdate(ctx, 1)
	require.NoError(t, err)
	require.NotEmpty(t, items)
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		require.Equal(t, item.CVE+"_KEV", item.UniqueKey)
		require.False(t, seen[item.UniqueKey])
		seen[item.UniqueKey] = true
		require.NotEmpty(t, item.Description)
		require.NotEmpty(t, item.Title)
		require.NotEmpty(t, item.Disclosure)
		require.Equal(t, Critical, item.Severity)
	}
	t.Logf("KEV catalog contains %d unique entries, latest addition %s", len(items), items[0].Disclosure)
}
