package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Triptee314/forge-identity/gen/forge/common/v1"
	identityv1 "github.com/Triptee314/forge-identity/gen/forge/identity/v1"
)

var (
	ErrInvalidSession = errors.New("invalid or expired session")
	ErrNameTaken      = errors.New("name already used")
)

// ---- sessions ----

// ConsumeSession revokes a refresh token and returns its member. Each token works once.
func (s *Store) ConsumeSession(ctx context.Context, tokenHash string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		UPDATE sessions SET revoked_at = now()
		WHERE refresh_token_hash = $1 AND revoked_at IS NULL AND expires_at > now()
		RETURNING member_id::text`, tokenHash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrInvalidSession
	}
	return id, err
}

// RevokeSession is logout. It is safe to call with an unknown or already revoked token.
func (s *Store) RevokeSession(ctx context.Context, tokenHash string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE sessions SET revoked_at = now() WHERE refresh_token_hash = $1 AND revoked_at IS NULL`, tokenHash)
	return err
}

// ---- lookups ----

func (s *Store) MemberExists(ctx context.Context, id string) (exists, active bool, err error) {
	err = s.pool.QueryRow(ctx, `SELECT is_active FROM members WHERE id = $1`, id).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	return err == nil, active, err
}

// GetMembers loads several members. Unknown ids are skipped.
func (s *Store) GetMembers(ctx context.Context, ids []string) ([]*identityv1.Member, error) {
	var out []*identityv1.Member
	for _, id := range ids {
		m, err := s.GetMember(ctx, id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// ListSummaries returns one page of summaries, ordered by id. Only verified members are listed.
func (s *Store) ListSummaries(ctx context.Context, afterID string, limit int) ([]*identityv1.MemberSummary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, full_name, COALESCE(avatar_url, ''), is_active, is_bot, version
		FROM members
		WHERE email_verified AND id::text > $1
		ORDER BY id::text LIMIT $2`, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*identityv1.MemberSummary
	for rows.Next() {
		m := &identityv1.MemberSummary{}
		if err := rows.Scan(&m.Id, &m.FullName, &m.AvatarUrl, &m.IsActive, &m.IsBot, &m.Version); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ---- changes that publish events ----

// UpdateMember changes name and/or avatar (an empty value means "leave as it is").
func (s *Store) UpdateMember(ctx context.Context, actor, id, name, avatar string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	sum := &identityv1.MemberSummary{Id: id}
	err = tx.QueryRow(ctx, `
		UPDATE members
		SET full_name = COALESCE(NULLIF($2, ''), full_name),
		    avatar_url = COALESCE(NULLIF($3, ''), avatar_url),
		    version = version + 1, updated_at = now()
		WHERE id = $1
		RETURNING full_name, COALESCE(avatar_url, ''), is_active, is_bot, version`, id, name, avatar,
	).Scan(&sum.FullName, &sum.AvatarUrl, &sum.IsActive, &sum.IsBot, &sum.Version)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := enqueue(ctx, tx, "member.updated", actor, func(m *commonv1.EventMeta) proto.Message {
		return &identityv1.MemberUpdated{Meta: m, Member: sum}
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// DeactivateMember switches a member off, ends all their sessions, and publishes the event.
func (s *Store) DeactivateMember(ctx context.Context, actor, id, reason string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var version int64
	err = tx.QueryRow(ctx, `
		UPDATE members SET is_active = FALSE, version = version + 1, updated_at = now()
		WHERE id = $1 RETURNING version`, id).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		`UPDATE sessions SET revoked_at = now() WHERE member_id = $1 AND revoked_at IS NULL`, id); err != nil {
		return err
	}
	if err := enqueue(ctx, tx, "member.deactivated", actor, func(m *commonv1.EventMeta) proto.Message {
		return &identityv1.MemberDeactivated{Meta: m, MemberId: id, Reason: reason, Version: version}
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// SetAdmin grants or removes the one platform-wide role. No event: nothing caches it.
func (s *Store) SetAdmin(ctx context.Context, id string, admin bool) error {
	if admin {
		_, err := s.pool.Exec(ctx,
			`INSERT INTO member_roles (member_id, role_name) VALUES ($1, 'ADMIN') ON CONFLICT DO NOTHING`, id)
		return err
	}
	_, err := s.pool.Exec(ctx, `DELETE FROM member_roles WHERE member_id = $1 AND role_name = 'ADMIN'`, id)
	return err
}

// CreateBot adds an agent as a member (is_bot = true) and publishes member.created.
func (s *Store) CreateBot(ctx context.Context, actor, name string) (string, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)

	sum := &identityv1.MemberSummary{FullName: name, IsActive: true, IsBot: true}
	err = tx.QueryRow(ctx, `
		INSERT INTO members (email, full_name, email_verified, is_bot)
		VALUES ($1, $2, TRUE, TRUE)
		ON CONFLICT (email) DO NOTHING
		RETURNING id::text, version`, name+"@bots.forge.local", name).Scan(&sum.Id, &sum.Version)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNameTaken
	}
	if err != nil {
		return "", err
	}
	if err := enqueue(ctx, tx, "member.created", actor, func(m *commonv1.EventMeta) proto.Message {
		return &identityv1.MemberCreated{Meta: m, Member: sum}
	}); err != nil {
		return "", err
	}
	return sum.Id, tx.Commit(ctx)
}

var _ = time.Second // keeps the time import in case you add expiry logic here

// SeedMember creates a verified member for demo data. Running it twice is safe: an email that
// already exists is left alone. Returns true if a new member was created.
func (s *Store) SeedMember(ctx context.Context, email, name, passwordHash string, admin bool) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)

	sum := &identityv1.MemberSummary{FullName: name, IsActive: true}
	err = tx.QueryRow(ctx, `
		INSERT INTO members (email, full_name, password_hash, email_verified)
		VALUES ($1, $2, $3, TRUE)
		ON CONFLICT (email) DO NOTHING
		RETURNING id::text, version`, email, name, passwordHash).Scan(&sum.Id, &sum.Version)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil // already there
	}
	if err != nil {
		return false, err
	}
	if admin {
		if _, err := tx.Exec(ctx,
			`INSERT INTO member_roles (member_id, role_name) VALUES ($1, 'ADMIN')`, sum.Id); err != nil {
			return false, err
		}
	}
	// The member row and its event are saved together, like every other change.
	if err := enqueue(ctx, tx, "member.created", sum.Id, func(m *commonv1.EventMeta) proto.Message {
		return &identityv1.MemberCreated{Meta: m, Member: sum}
	}); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}
// BotID finds an active bot member by name (bots have the address <name>@bots.forge.local).
func (s *Store) BotID(ctx context.Context, name string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx,
		`SELECT id::text FROM members WHERE email = $1 AND is_bot AND is_active`,
		name+"@bots.forge.local").Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}