package pawpal

import (
	"crypto/subtle"
	"fmt"
	"math"
)

type WebhookOutcome string

const (
	WebhookUnauthorized WebhookOutcome = "unauthorized"
	WebhookMalformed    WebhookOutcome = "malformed"
	WebhookApproved     WebhookOutcome = "approved"
)

type WebhookVerification struct {
	Outcome WebhookOutcome
	OrderID int64
}

func CreateCheckoutURL(orderID int64) string {
	return fmt.Sprintf("https://pawpal.example/checkout?orderId=%d", orderID)
}

func VerifyWebhook(providedKey, expectedKey string, payload any) WebhookVerification {
	if expectedKey == "" || len(providedKey) != len(expectedKey) || subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) != 1 {
		return WebhookVerification{Outcome: WebhookUnauthorized, OrderID: 0}
	}

	payloadRecord, _ := payload.(map[string]any)
	if payloadRecord == nil {
		return WebhookVerification{Outcome: WebhookMalformed, OrderID: 0}
	}

	orderID, ok := payloadRecord["orderId"].(float64)
	if !ok || orderID <= 0 || orderID > 9_007_199_254_740_991 || orderID != math.Trunc(orderID) || payloadRecord["status"] != "approved" {
		return WebhookVerification{Outcome: WebhookMalformed, OrderID: 0}
	}

	return WebhookVerification{Outcome: WebhookApproved, OrderID: int64(orderID)}
}
