package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/timestamppb"

	identityv1 "github.com/Triptee314/forge-identity/gen/forge/identity/v1"
)

var ErrNotFound = errors.New("member not found")

type Store struct {
	pool *pgxpool.Pool
}

// New opens a pool of database connections and checks that the database answers.
func New(ctx context.Context, url string) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		return nil, err
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

// GetMember loads one member and their platform roles.
func (s *Store) GetMember(ctx context.Context, id string) (*identityv1.Member, error) {
	m := &identityv1.Member{}
	var created, updated time.Time

	err := s.pool.QueryRow(ctx, `
		SELECT id::text, email, full_name, COALESCE(avatar_url, ''),
		       is_bot, is_active, version, created_at, updated_at
		FROM members WHERE id = $1`, id,
	).Scan(&m.Id, &m.Email, &m.FullName, &m.AvatarUrl,
		&m.IsBot, &m.IsActive, &m.Version, &created, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	m.CreatedAt = timestamppb.New(created)
	m.UpdatedAt = timestamppb.New(updated)

	rows, err := s.pool.Query(ctx, `SELECT role_name FROM member_roles WHERE member_id = $1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return nil, err
		}
		if role == "ADMIN" {
			m.Roles = append(m.Roles, identityv1.Role_ROLE_ADMIN)
		}
	}
	return m, rows.Err()
}