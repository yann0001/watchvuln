package main

import "testing"

func TestWebhookSummary(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{
			"initial",
			`{"type":"watchvuln-initial","content":{"version":"a\r\nb","provider":[{"name":"a\nb"}],"failed_provider":[]}}`,
			"recv initial data: providers=1 failed=0",
		},
		{
			"text",
			`{"type":"watchvuln-text","content":{
				"message":"a\r\nb"
			}}`,
			"recv text data: bytes=4",
		},
		{
			"vuln",
			`{"type":"watchvuln-vulninfo","content":{"title":"a\nb","references":["a","b"]}}`,
			"recv vuln data: references=2",
		},
		{
			"unknown",
			`{"type":"other\r\nvalue",
			  "content":{"message":"private"}}`,
			"recv unknown data",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := webhookSummary([]byte(tc.body))
			if err != nil || got != tc.want {
				t.Fatalf("webhookSummary() = %q, %v, want %q, nil", got, err, tc.want)
			}
		})
	}
}

func TestWebhookSummaryRejectsInvalidData(t *testing.T) {
	for _, body := range []string{
		`{"type":`,
		`{"type":"watchvuln-initial","content":{"provider":"invalid"}}`,
		`{"type":"watchvuln-text","content":{"message":123}}`,
		`{"type":"watchvuln-vulninfo","content":{"references":false}}`,
	} {
		if got, err := webhookSummary([]byte(body)); err == nil || got != "" {
			t.Errorf("webhookSummary(%q) = %q, %v, want empty summary and error", body, got, err)
		}
	}
}
