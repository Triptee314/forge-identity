package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Key is one row of signing_keys.
type Key struct {
	Kid           string
	Algorithm     string
	PublicKeyPEM  string
	PrivateKeyRef string // the private key itself, in development. See the note below.
	CreatedAt     time.Time
	RetiredAt     *time.Time
}

// ListKeys returns every key, oldest first.
func (s *Store) ListKeys(ctx context.Context) ([]Key, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT kid, algorithm, public_key, private_key_ref, created_at, retired_at
		FROM signing_keys ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Key
	for rows.Next() {
		var k Key
		if err := rows.Scan(&k.Kid, &k.Algorithm, &k.PublicKeyPEM, &k.PrivateKeyRef, &k.CreatedAt, &k.RetiredAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) InsertKey(ctx context.Context, k Key) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO signing_keys (kid, algorithm, public_key, private_key_ref)
		VALUES ($1, $2, $3, $4)`, k.Kid, k.Algorithm, k.PublicKeyPEM, k.PrivateKeyRef)
	return err
}

// CreateSession stores the HASH of a refresh token. The token itself is never stored.
func (s *Store) CreateSession(ctx context.Context, memberID, tokenHash string, expires time.Time) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO sessions (member_id, refresh_token_hash, expires_at)
		VALUES ($1, $2, $3)`, memberID, tokenHash, expires)
	return err
}

// Credentials is what login needs to check a password.
type Credentials struct {
	ID            string
	PasswordHash  string
	EmailVerified bool
	IsActive      bool
}

func (s *Store) GetCredentials(ctx context.Context, email string) (*Credentials, error) {
	c := &Credentials{}
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, COALESCE(password_hash, ''), email_verified, is_active
		FROM members WHERE email = $1`, email,
	).Scan(&c.ID, &c.PasswordHash, &c.EmailVerified, &c.IsActive)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}