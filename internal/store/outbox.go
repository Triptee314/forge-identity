package store

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/Triptee314/forge-identity/gen/forge/common/v1"
)

// enqueue writes an event into outbox_events using the SAME transaction as the data change.
// The row id doubles as the event_id, so a retried publish keeps the same id.
func enqueue(ctx context.Context, tx pgx.Tx, eventType, actor string, build func(*commonv1.EventMeta) proto.Message) error {
	id := uuid.NewString()
	meta := &commonv1.EventMeta{
		EventId:       id,
		EventType:     eventType,
		OccurredAt:    timestamppb.Now(),
		ActorMemberId: actor,
		SchemaVersion: 1,
	}
	payload, err := protojson.Marshal(build(meta))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO outbox_events (id, event_type, payload) VALUES ($1, $2, $3::jsonb)`,
		id, eventType, string(payload))
	return err
}

// PublishFunc sends one event. It returns an error if the event could not be delivered.
type PublishFunc func(id, subject string, payload []byte) error

// PublishPending sends up to 50 unsent events, oldest first, and marks each one sent.
// It stops at the first failure, so order is kept and the rest wait for the next round.
func (s *Store) PublishPending(ctx context.Context, publish PublishFunc) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	rows, err := tx.Query(ctx, `
		SELECT id::text, event_type, payload
		FROM outbox_events
		WHERE published_at IS NULL
		ORDER BY created_at
		LIMIT 50
		FOR UPDATE SKIP LOCKED`)
	if err != nil {
		return 0, err
	}
	type item struct {
		id, subject string
		payload     []byte
	}
	var batch []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.id, &it.subject, &it.payload); err != nil {
			rows.Close()
			return 0, err
		}
		batch = append(batch, it)
	}
	rows.Close() // must be closed before the transaction is used again
	if err := rows.Err(); err != nil {
		return 0, err
	}

	done := 0
	for _, it := range batch {
		if err := publish(it.id, it.subject, it.payload); err != nil {
			if cerr := tx.Commit(ctx); cerr != nil { // keep the ones already sent
				return done, cerr
			}
			return done, err
		}
		if _, err := tx.Exec(ctx, `UPDATE outbox_events SET published_at = now() WHERE id = $1`, it.id); err != nil {
			return done, err
		}
		done++
	}
	return done, tx.Commit(ctx)
}