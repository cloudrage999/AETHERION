package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"
)

// SSH certificate authority (CAP-ROC-004, CAP-INT-044). Each organization has its own Ed25519
// CA, sealed with the platform master key. A session signs the user's own public key for
// the target's login name until the grant ends: no private key or password leaves the
// platform or reaches the browser, and nothing long-lived is handed out.

func (s *Service) caSigner(ctx context.Context, tx pgx.Tx, tenantID, cellID string) (ssh.Signer, string, error) {
	var pubText string
	var nonce, sealed []byte
	err := tx.QueryRow(ctx, `SELECT public_key, key_nonce, key_sealed FROM rm_ssh_ca`).Scan(&pubText, &nonce, &sealed)
	if err == pgx.ErrNoRows {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, "", err
		}
		sp, err := ssh.NewPublicKey(pub)
		if err != nil {
			return nil, "", err
		}
		pubText = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " aetherion-ca"
		nonce, sealed, err = s.Secrets.Seal(priv.Seed(), tenantID+"|ssh-ca")
		if err != nil {
			return nil, "", err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO rm_ssh_ca (tenant_id, cell_id, public_key, key_nonce, key_sealed) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (tenant_id) DO NOTHING`, tenantID, cellID, pubText, nonce, sealed); err != nil {
			return nil, "", err
		}
		if err := tx.QueryRow(ctx, `SELECT public_key, key_nonce, key_sealed FROM rm_ssh_ca`).Scan(&pubText, &nonce, &sealed); err != nil {
			return nil, "", err
		}
	} else if err != nil {
		return nil, "", err
	}
	seed, err := s.Secrets.Open(nonce, sealed, tenantID+"|ssh-ca")
	if err != nil {
		return nil, "", err
	}
	signer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
	return signer, pubText, err
}

// CA returns the organization's SSH CA public key, creating the CA on first use.
func (s *Service) CA(ctx context.Context, tx pgx.Tx, tenantID, cellID string) (string, error) {
	_, pub, err := s.caSigner(ctx, tx, tenantID, cellID)
	return pub, err
}

// ParseUserKey accepts an OpenSSH public key line and refuses weak keys.
func ParseUserKey(line string) (ssh.PublicKey, error) {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(line)))
	if err != nil {
		return nil, fmt.Errorf("public_key must be an OpenSSH public key line")
	}
	if _, ok := pk.(*ssh.Certificate); ok {
		return nil, fmt.Errorf("public_key must be a plain key, not a certificate")
	}
	switch pk.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
		return pk, nil
	case ssh.KeyAlgoRSA:
		if ck, ok := pk.(ssh.CryptoPublicKey); ok {
			if r, ok := ck.CryptoPublicKey().(interface{ Size() int }); ok && r.Size()*8 >= 3072 {
				return pk, nil
			}
		}
		return nil, fmt.Errorf("RSA keys must be at least 3072 bits; prefer ed25519")
	}
	return nil, fmt.Errorf("unsupported key type %s", pk.Type())
}

func (s *Service) signUserCert(ctx context.Context, tx pgx.Tx, tenantID, cellID string, pk ssh.PublicKey, keyID, principal string, until time.Time) (string, uint64, error) {
	signer, _, err := s.caSigner(ctx, tx, tenantID, cellID)
	if err != nil {
		return "", 0, err
	}
	var serial uint64
	if err := tx.QueryRow(ctx, `UPDATE rm_ssh_ca SET next_serial = next_serial + 1 RETURNING next_serial - 1`).Scan(&serial); err != nil {
		return "", 0, err
	}
	now := s.now()
	cert := &ssh.Certificate{
		Key: pk, Serial: serial, CertType: ssh.UserCert, KeyId: keyID, ValidPrincipals: []string{principal},
		ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(until.Unix()),
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		return "", 0, err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))), serial, nil
}
