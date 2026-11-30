package tokens

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Triptee314/forge-identity/internal/store"
)

// Claims is what we put inside the token.
type Claims struct {
	jwt.RegisteredClaims // sub (member id), iat, exp
	IsAdmin bool         `json:"is_admin"`
	IsBot   bool         `json:"is_bot"`
	Scopes  []string     `json:"scopes"`
	Kid     string       `json:"-"` // filled in when verifying, copied from the header
}

type Manager struct {
	ttl     time.Duration
	signKid string
	signKey *rsa.PrivateKey
	pub     map[string]*rsa.PublicKey // every key we ever issued, so old tokens still verify
}

// Load reads the keys from the database. If there is no active key, it makes one.
func Load(ctx context.Context, st *store.Store, ttl time.Duration) (*Manager, error) {
	keys, err := st.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	m := &Manager{ttl: ttl, pub: map[string]*rsa.PublicKey{}}
	for _, k := range keys {
		pub, err := parsePublic(k.PublicKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", k.Kid, err)
		}
		m.pub[k.Kid] = pub
		if k.RetiredAt == nil {
			priv, err := parsePrivate(k.PrivateKeyRef)
			if err != nil {
				return nil, fmt.Errorf("key %s: %w", k.Kid, err)
			}
			m.signKid, m.signKey = k.Kid, priv // keys come oldest first, so the newest active one wins
		}
	}
	if m.signKey == nil {
		if err := m.generate(ctx, st); err != nil {
			return nil, err
		}
	}
	log.Printf("signing key ready kid=%s", m.signKid)
	return m, nil
}

func (m *Manager) generate(ctx context.Context, st *store.Store) error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	idBytes := make([]byte, 8)
	if _, err := rand.Read(idBytes); err != nil {
		return err
	}
	kid := hex.EncodeToString(idBytes)

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return err
	}
	err = st.InsertKey(ctx, store.Key{
		Kid:           kid,
		Algorithm:     "RS256",
		PublicKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
		PrivateKeyRef: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
	})
	if err != nil {
		return err
	}
	m.signKid, m.signKey = kid, priv
	m.pub[kid] = &priv.PublicKey
	return nil
}

// Issue signs a new access token and returns it with its expiry time.
func (m *Manager) Issue(sub string, isAdmin, isBot bool, scopes []string) (string, time.Time, error) {
	now := time.Now()
	exp := now.Add(m.ttl)
	c := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   sub,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
		IsAdmin: isAdmin, IsBot: isBot, Scopes: scopes,
	}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	t.Header["kid"] = m.signKid
	signed, err := t.SignedString(m.signKey)
	return signed, exp, err
}

// Verify checks the signature and expiry and returns the claims.
func (m *Manager) Verify(raw string) (*Claims, error) {
	c := &Claims{}
	t, err := jwt.ParseWithClaims(raw, c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		k, ok := m.pub[kid]
		if !ok {
			return nil, errors.New("unknown key id")
		}
		return k, nil
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithExpirationRequired())
	if err != nil {
		return nil, err
	}
	if c.Subject == "" {
		return nil, errors.New("token has no subject")
	}
	c.Kid, _ = t.Header["kid"].(string)
	return c, nil
}

func parsePublic(s string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("bad public key PEM")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA key")
	}
	return rk, nil
}

func parsePrivate(s string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("bad private key PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA key")
	}
	return rk, nil
}