package provider

import "context"

// CredentialReissuer re-issues the credential a connection authenticates with (CAP-MIG-030):
// it sets newSecret at the issuer using the current credential, then proves the new one works
// and reports whether the old one is now refused. The old secret is used only to authenticate,
// never returned or exported.
type CredentialReissuer interface {
	ReissueCredential(ctx context.Context, c Connection, newSecret string) (*ReissueResult, error)
}

// ReissueResult reports what a re-issuance did.
type ReissueResult struct {
	Principal   string `json:"principal"`
	Applied     bool   `json:"applied"`      // the issuer now holds the new credential
	NewVerified bool   `json:"new_verified"` // a fresh login with the new credential succeeded
	OldRejected bool   `json:"old_rejected"` // a fresh login with the old credential was refused
	Detail      string `json:"detail,omitempty"`
}
