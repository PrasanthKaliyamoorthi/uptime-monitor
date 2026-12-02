package model

import "time"

const (
	TokenPolicyRead  = "read"
	TokenPolicyWrite = "write"

	TokenTypeAdmin      = "admin"
	TokenTypeStatusPage = "status_page"
)

// APIToken represents an authorized programmatic API access token.
type APIToken struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	TokenPrefix    string     `json:"token_prefix"` // e.g. "upt_a1b2c3..."
	TokenHash      string     `json:"-"`            // SHA-256 hash of secret token
	Policy         string     `json:"policy"`       // "read" or "write"
	TokenType      string     `json:"token_type"`   // "admin" or "status_page"
	StatusPageID   string     `json:"status_page_id,omitempty"`
	StatusPageName string     `json:"status_page_name,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
}

// CreatedAPIToken is returned only when generating a new token to expose the plaintext secret once.
type CreatedAPIToken struct {
	APIToken
	Token string `json:"token"`
}
