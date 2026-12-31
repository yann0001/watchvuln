package push

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/kataras/golog"
	lark "github.com/larksuite/oapi-sdk-go/v2"
	"github.com/zema1/watchvuln/grab"
)

var _ = TextPusher(&Lark{})

const TypeLark = "lark"

type LarkConfig struct {
	Type        string `json:"type" yaml:"type"`
	AccessToken string `yaml:"access_token" json:"access_token"`
	SignSecret  string `yaml:"sign_secret" json:"sign_secret"`
}

type Lark struct {
	log *golog.Logger
	bot *lark.CustomerBot
}

func NewLark(config *LarkConfig) TextPusher {
	// todo: split endpoint
	endpoint := config.AccessToken
	if !strings.HasPrefix(config.AccessToken, "http") {
		endpoint = "https://open.feishu.cn/open-apis/bot/v2/hook/" + config.AccessToken
	}
	bot := lark.NewCustomerBot(endpoint, config.SignSecret)
	return &Lark{
		bot: bot,
		log: golog.Child("[pusher-lark]"),
	}
}

func (d *Lark) send(kind string, message any) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*3)
	defer cancel()
	resp, err := d.bot.SendMessage(ctx, kind, message)
	if err != nil {
		// Transport errors may include the full webhook URL.
		return fmt.Errorf("failed to send lark %s (%T)", kind, err)
	}
	// The SDK treats an absent code (including {} and null) as success.
	// Older custom bot endpoints return StatusCode instead of code.
	var result struct {
		Code       *int `json:"code"`
		StatusCode *int `json:"StatusCode"`
	}
	if err := json.Unmarshal(resp.RawBody, &result); err != nil || (result.Code == nil && result.StatusCode == nil) {
		return fmt.Errorf("failed to send lark %s (HTTP %d, missing result code)", kind, resp.StatusCode)
	}
	code := resp.CodeError.Code
	if code == 0 && result.StatusCode != nil {
		code = *result.StatusCode
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || code != 0 {
		return fmt.Errorf("failed to send lark %s (HTTP %d, code %d)", kind, resp.StatusCode, code)
	}
	return nil
}

func (d *Lark) PushText(s string) error {
	d.log.Info("sending text")
	return d.send("text", lark.MessageText{Text: s})
}

func (d *Lark) PushVuln(v *grab.VulnInfo) error {
	d.log.Info("sending advisory card")
	return d.send("interactive", larkVulnCard(v))
}

func (d *Lark) PushMarkdown(title, content string) error {
	d.log.Info("sending markdown")
	title = strings.ReplaceAll(title, "&nbsp;", "")
	content = strings.ReplaceAll(content, "&nbsp;", "")
	msg := &lark.MessageCardDiv{
		Text: &lark.MessageCardLarkMd{Content: content},
	}
	card := lark.MessageCard{
		Header: &lark.MessageCardHeader{
			Title: &lark.MessageCardPlainText{Content: title},
		},
		Elements: []lark.MessageCardElement{msg},
	}
	return d.send("interactive", card)
}
