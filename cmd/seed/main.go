package main

import (
	"context"
	"log"
	"os"
	"errors"
	"golang.org/x/crypto/bcrypt"

	"github.com/Triptee314/forge-identity/internal/store"
)

type person struct {
	email string
	name  string
	admin bool
}

var people = []person{
	{"aarav@forge.demo", "Aarav Khanna", true},
	{"diya@forge.demo", "Diya Patel", false},
	{"riya@forge.demo", "Riya Sharma", false},
	{"aman@forge.demo", "Aman Verma", false},
	{"sneha@forge.demo", "Sneha Nair", false},
	{"kabir@forge.demo", "Kabir Bansal", false},
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	ctx := context.Background()
	st, err := store.New(ctx, env("DATABASE_URL", "postgres://forge:forge@127.0.0.1:5441/identity"))
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer st.Close()

	password := env("SEED_PASSWORD", "forge-demo-123")
	created := 0
	for _, p := range people {
		// Each person gets their own hash. bcrypt adds a random salt, so no two hashes match.
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			log.Fatal(err)
		}
		isNew, err := st.SeedMember(ctx, p.email, p.name, string(hash), p.admin)
		if err != nil {
			log.Fatalf("%s: %v", p.email, err)
		}
		if isNew {
			created++
			log.Printf("created %s", p.email)
		} else {
			log.Printf("%s already exists", p.email)
		}
	}
		if _, err := st.CreateBot(ctx, "", "github-bot"); err == nil {
		log.Printf("created github-bot")
	} else if errors.Is(err, store.ErrNameTaken) {
		log.Printf("github-bot already exists")
	} else {
		log.Fatalf("github-bot: %v", err)
	}
	log.Printf("done: %d new members. Password for everyone: %s", created, password)
}