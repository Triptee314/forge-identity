package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"github.com/Triptee314/forge-identity/migrations"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
	"github.com/Triptee314/forge-identity/internal/mailer"
	"time"
	"github.com/Triptee314/forge-identity/internal/tokens"
	identityv1 "github.com/Triptee314/forge-identity/gen/forge/identity/v1"
	"github.com/Triptee314/forge-identity/internal/server"
	"github.com/Triptee314/forge-identity/internal/store"
	"github.com/Triptee314/forge-identity/internal/events"
)

// env reads a setting from the environment, or uses a default for local work.
func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.New(ctx, env("DATABASE_URL", "postgres://forge:forge@localhost:5441/identity"))
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer st.Close()
		if err := st.Migrate(ctx, migrations.FS); err != nil {
		log.Fatalf("migrate: %v", err)
	}
	tk, err := tokens.Load(ctx, st, 15*time.Minute)
	if err != nil {
		log.Fatalf("tokens: %v", err)
	}	
	lis, err := net.Listen("tcp", env("GRPC_ADDR", ":9001"))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
		pub, err := events.Connect(env("NATS_URL", "nats://localhost:4222"))
	if err != nil {
		log.Fatalf("nats: %v", err)
	}
	go pub.Run(ctx, st)

	g := grpc.NewServer()
	mail := mailer.New(env("SMTP_ADDR", "localhost:1025"), env("MAIL_FROM", "no-reply@forge.local"))
	otpSecret := []byte(env("OTP_SECRET", "dev-only-change-me"))
	srv := server.New(st, mail, otpSecret, tk)
	srv.ServiceSecret = env("SERVICE_SECRET", "dev-service-secret")
	srv.PipelineSecret = env("PIPELINE_SECRET", "dev-pipeline-secret")
	identityv1.RegisterIdentityServiceServer(g, srv)
	reflection.Register(g) // lets tools discover the API; fine for development

	go func() {
		<-ctx.Done()
		g.GracefulStop()
	}()

	log.Printf("identity listening on %s", lis.Addr())
	if err := g.Serve(lis); err != nil {
		log.Fatalf("serve: %v", err)
	}
}