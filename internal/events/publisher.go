package events

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/Triptee314/forge-identity/internal/store"
)

const streamName = "MEMBER"

type Publisher struct {
	nc *nats.Conn
	js nats.JetStreamContext
}

// Connect does not fail if NATS is down. It keeps retrying in the background,
// so Identity can still serve logins while the event bus is unavailable.
func Connect(url string) (*Publisher, error) {
	nc, err := nats.Connect(url,
		nats.Name("identity"),
		nats.RetryOnFailedConnect(true),
		nats.MaxReconnects(-1),
	)
	if err != nil {
		return nil, err
	}
	js, err := nc.JetStream()
	if err != nil {
		return nil, err
	}
	return &Publisher{nc: nc, js: js}, nil
}

// ensureStream creates the stream that stores member events, if it does not exist yet.
func (p *Publisher) ensureStream() error {
	_, err := p.js.StreamInfo(streamName)
	if errors.Is(err, nats.ErrStreamNotFound) {
		_, err = p.js.AddStream(&nats.StreamConfig{
			Name:     streamName,
			Subjects: []string{"member.>"},
			Storage:  nats.FileStorage,
			MaxAge:   7 * 24 * time.Hour,
		})
	}
	return err
}

// Run is the outbox worker. Every second it sends whatever is waiting in the outbox.
func (p *Publisher) Run(ctx context.Context, st *store.Store) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	ready := false
	for {
		select {
		case <-ctx.Done():
			p.nc.Drain()
			return
		case <-t.C:
		}
		if !ready {
			if err := p.ensureStream(); err != nil {
				log.Printf("events: waiting for nats: %v", err)
				continue
			}
			ready = true
		}
		n, err := st.PublishPending(ctx, func(id, subject string, payload []byte) error {
			_, err := p.js.Publish(subject, payload, nats.MsgId(id))
			return err
		})
		if err != nil {
			log.Printf("events: publish: %v", err)
		}
		if n > 0 {
			log.Printf("events: published %d", n)
		}
	}
}