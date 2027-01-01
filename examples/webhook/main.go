package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/zema1/watchvuln/grab"
	"github.com/zema1/watchvuln/push"
)

func main() {
	if len(os.Args) == 1 {
		fmt.Printf("Usage: %s listen-addr\nex: %s 127.0.0.1:1111\n", os.Args[0], os.Args[0])
		os.Exit(0)
	}
	addr := os.Args[1]
	fmt.Printf("webhook server url: %s\n", fmt.Sprintf("http://%s/webhook", addr))

	http.HandleFunc("/webhook", handleWebhookData)

	if err := http.ListenAndServe(addr, http.DefaultServeMux); err != nil {
		panic(err)
	}
}

type WebhookData struct {
	Type    string          `json:"type"`
	Content json.RawMessage `json:"content"`
}

func handleWebhookData(writer http.ResponseWriter, request *http.Request) {
	data, err := io.ReadAll(request.Body)
	if err != nil {
		fmt.Println("failed to read webhook body")
		writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	summary, err := webhookSummary(data)
	if err != nil {
		fmt.Println("invalid webhook data")
		writer.WriteHeader(http.StatusInternalServerError)
		writer.Write([]byte(err.Error()))
		return
	}
	fmt.Println(summary)
}

// Only log fixed labels and counts. Webhook payloads may contain newlines or sensitive text.
func webhookSummary(data []byte) (string, error) {
	var wd WebhookData
	if err := json.Unmarshal(data, &wd); err != nil {
		return "", err
	}
	switch wd.Type {
	case push.RawMessageTypeInitial:
		var msg push.InitialMessage
		if err := json.Unmarshal(wd.Content, &msg); err != nil {
			return "", err
		}
		return fmt.Sprintf("recv initial data: providers=%d failed=%d", len(msg.Provider), len(msg.FailedProvider)), nil
	case push.RawMessageTypeText:
		var msg push.TextMessage
		if err := json.Unmarshal(wd.Content, &msg); err != nil {
			return "", err
		}
		return fmt.Sprintf("recv text data: bytes=%d", len(msg.Message)), nil
	case push.RawMessageTypeVulnInfo:
		var msg grab.VulnInfo
		if err := json.Unmarshal(wd.Content, &msg); err != nil {
			return "", err
		}
		return fmt.Sprintf("recv vuln data: references=%d", len(msg.References)), nil
	default:
		return "recv unknown data", nil
	}
}
