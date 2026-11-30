package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
		"google.golang.org/protobuf/proto"

	commonv1 "github.com/Triptee314/forge-identity/gen/forge/common/v1"
	identityv1 "github.com/Triptee314/forge-identity/gen/forge/identity/v1"
)

var (
	ErrEmailTaken      = errors.New("email already registered")
	ErrNoOTP           = errors.New("no active code")
	ErrOTPInvalid      = errors.New("wrong code")
	ErrOTPExpired      = errors.New("code expired")
	ErrTooManyAttempts = errors.New("too many attempts")
)

const MaxOTPAttempts = 5

// CreateUnverifiedMember inserts a new member. If the email already exists but was
// never verified, it refreshes the name and password instead. A verified email is refused.
func (s *Store) CreateUnverifiedMember(ctx context.Context, email, fullName, passwordHash string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO members (email, full_name, password_hash)
		VALUES ($1, $2, $3)
		ON CONFLICT (email) DO UPDATE
		   SET full_name = EXCLUDED.full_name,
		       password_hash = EXCLUDED.password_hash,
		       updated_at = now()
		   WHERE members.email_verified = FALSE
		RETURNING id::text`, email, fullName, passwordHash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrEmailTaken // the conflict row was verified, so nothing was returned
	}
	return id, err
}

// SaveOTP cancels any earlier unused codes for the member and stores the new one.
func (s *Store) SaveOTP(ctx context.Context, memberID, codeHash string, ttl time.Duration) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx,
		`UPDATE otp_codes SET used_at = now() WHERE member_id = $1 AND used_at IS NULL`, memberID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO otp_codes (member_id, code_hash, expires_at)
		VALUES ($1, $2, now() + make_interval(secs => $3))`,
		memberID, codeHash, ttl.Seconds()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// VerifyOTP checks a code. On success it marks the code used and the email verified,
// and returns the member id. A wrong guess is counted, even though we return an error.
func (s *Store) VerifyOTP(ctx context.Context, email, codeHash string) (string, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)

	var memberID, otpID, stored string
	var attempts int
	var expired bool
	err = tx.QueryRow(ctx, `
		SELECT m.id::text, o.id::text, o.code_hash, o.attempts, o.expires_at < now()
		FROM members m JOIN otp_codes o ON o.member_id = m.id
		WHERE m.email = $1 AND o.used_at IS NULL
		ORDER BY o.created_at DESC LIMIT 1
		FOR UPDATE OF o`, email).Scan(&memberID, &otpID, &stored, &attempts, &expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNoOTP
	}
	if err != nil {
		return "", err
	}
	if attempts >= MaxOTPAttempts {
		return "", ErrTooManyAttempts
	}
	if expired {
		return "", ErrOTPExpired
	}
	if subtle.ConstantTimeCompare([]byte(stored), []byte(codeHash)) != 1 {
		if _, err := tx.Exec(ctx, `UPDATE otp_codes SET attempts = attempts + 1 WHERE id = $1`, otpID); err != nil {
			return "", err
		}
		if err := tx.Commit(ctx); err != nil { // keep the counted attempt
			return "", err
		}
		return "", ErrOTPInvalid
	}

	if _, err := tx.Exec(ctx, `UPDATE otp_codes SET used_at = now() WHERE id = $1`, otpID); err != nil {
		return "", err
	}
	sum := &identityv1.MemberSummary{Id: memberID}
	if err := tx.QueryRow(ctx, `
		UPDATE members SET email_verified = TRUE, version = version + 1, updated_at = now()
		WHERE id = $1
		RETURNING full_name, COALESCE(avatar_url, ''), is_active, is_bot, version`, memberID,
	).Scan(&sum.FullName, &sum.AvatarUrl, &sum.IsActive, &sum.IsBot, &sum.Version); err != nil {
		return "", err
	}
	if err := enqueue(ctx, tx, "member.created", memberID, func(meta *commonv1.EventMeta) proto.Message {
		return &identityv1.MemberCreated{Meta: meta, Member: sum}
	}); err != nil {
		return "", err
	}
	return memberID, tx.Commit(ctx)
}