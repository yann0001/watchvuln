package grab

import (
	"context"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestOSCS(t *testing.T) {
	assert := require.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*300)
	defer cancel()
	grab := NewOSCSCrawler()
	vulns, latest, err := Fetch(ctx, grab, 3)
	assert.Nil(err)

	assert.False(latest.IsZero())
	for _, v := range vulns {
		assert.NotEmpty(v.UniqueKey)
		assert.NotEmpty(v.Description)
		assert.NotEmpty(v.Title)
		assert.NotEmpty(v.Disclosure)
		assert.NotEmpty(v.From)
	}
	assert.NotEmpty(vulns)
	assert.LessOrEqual(len(vulns), 3*OSCSPageSize)
}
