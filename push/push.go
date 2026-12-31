package push

import (
	"time"

	"github.com/hashicorp/go-multierror"
	"github.com/zema1/watchvuln/grab"
)

// TextPusher is a type that can push text and markdown messages.
type TextPusher interface {
	PushText(s string) error
	PushMarkdown(title, content string) error
}

// RawPusher is a type that can push raw messages.
type RawPusher interface {
	PushRaw(r *RawMessage) error
}

type multiPusher struct {
	textPusher []TextPusher
	rawPusher  []RawPusher

	interval time.Duration
}

// MultiTextPusher returns a TextPusher that pushes to all the given pushers.
func MultiTextPusher(pushers ...TextPusher) TextPusher {
	return &multiPusher{textPusher: pushers}
}

// NewMultiTextPusherWithInterval returns a TextPusher that pushes to all the given pushers with interval.
func NewMultiTextPusherWithInterval(interval time.Duration, pushers ...TextPusher) TextPusher {
	return &multiPusher{textPusher: pushers, interval: interval}
}

// MultiRawPusher returns a RawPusher that pushes to all the given pushers.
func MultiRawPusher(pushers ...RawPusher) RawPusher {
	return &multiPusher{rawPusher: pushers}
}

// NewMultiRawPusherWithInterval returns a RawPusher that pushes to all the given pushers with interval.
func NewMultiRawPusherWithInterval(interval time.Duration, pushers ...RawPusher) RawPusher {
	return &multiPusher{rawPusher: pushers, interval: interval}
}

// PushVuln lets structured channels render the original alert. Markdown
// rendering truncates and escapes fields, so give it a private value copy.
func PushVuln(p TextPusher, v *grab.VulnInfo) error {
	if structured, ok := p.(interface{ PushVuln(*grab.VulnInfo) error }); ok {
		return structured.PushVuln(v)
	}
	item := *v
	return p.PushMarkdown(item.Title, RenderVulnInfo(&item))
}

func (m *multiPusher) PushVuln(v *grab.VulnInfo) error {
	return m.eachText(func(p TextPusher) error { return PushVuln(p, v) })
}

func (m *multiPusher) PushText(s string) error {
	return m.eachText(func(p TextPusher) error { return p.PushText(s) })
}

func (m *multiPusher) PushMarkdown(title, content string) error {
	return m.eachText(func(p TextPusher) error { return p.PushMarkdown(title, content) })
}

func (m *multiPusher) eachText(send func(TextPusher) error) error {
	var pushErr *multierror.Error
	for _, push := range m.textPusher {
		if err := send(push); err != nil {
			pushErr = multierror.Append(pushErr, err)
		}
		if m.interval != 0 {
			time.Sleep(m.interval)
		}
	}
	return pushErr.ErrorOrNil()
}

func (m *multiPusher) PushRaw(r *RawMessage) error {
	for _, push := range m.rawPusher {
		if err := push.PushRaw(r); err != nil {
			return err
		}
		if m.interval != 0 {
			time.Sleep(m.interval)
		}
	}
	return nil
}
