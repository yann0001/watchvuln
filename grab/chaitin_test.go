package grab

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestChaitin(t *testing.T) {
	assert := require.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*300)
	defer cancel()
	grab := NewChaitinCrawler()
	vulns, err := grab.GetUpdate(ctx, 3)
	assert.NoError(err)

	seen := make(map[string]bool)
	valuable := 0
	for _, v := range vulns {
		assert.False(seen[v.UniqueKey])
		seen[v.UniqueKey] = true
		if grab.IsValuable(v) {
			valuable++
		}
		assert.NotEmpty(v.UniqueKey)
		assert.NotEmpty(v.Title)
		assert.NotEmpty(v.Disclosure)
		assert.NotEmpty(v.From)
	}
	assert.NotEmpty(vulns)
	assert.LessOrEqual(len(vulns), 3*chaitinPageSize)
	t.Logf("unique=%d high_or_critical=%d", len(vulns), valuable)
}

func TestChineseCharacter(t *testing.T) {
	assert := require.New(t)
	assert.False(ContainsChinese("hello"))
	assert.False(ContainsChinese("CVE-2023-0101"))
	assert.True(ContainsChinese("CyberPanel upgrademysqlstatus 远程命令执行漏洞"))
}
