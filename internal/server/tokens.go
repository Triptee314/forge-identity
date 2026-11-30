package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	identityv1 "github.com/Triptee314/forge-identity/gen/forge/identity/v1"
	"github.com/Triptee314/forge-identity/internal/store"
)

const refreshTTL = 30 * 24 * time.Hour

// Used when the email doesn't exist, so a login attempt takes the same time either way.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("not-a-real-password"), bcrypt.DefaultCost)

// issuePair makes an access token and a refresh token for a member.
func (s *Server) issuePair(ctx context.Context, m *identityv1.Member) (*identityv1.TokenPair, error) {
	isAdmin := false
	for _, r := range m.Roles {
		if r == identityv1.Role_ROLE_ADMIN {
			isAdmin = true
		}
	}
	access, exp, err := s.tokens.Issue(m.Id, isAdmin, m.IsBot, nil)
	if err != nil {
		return nil, err
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	refresh := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(refresh))
	if err := s.store.CreateSession(ctx, m.Id, hex.EncodeToString(sum[:]), time.Now().Add(refreshTTL)); err != nil {
		return nil, err
	}
	return &identityv1.TokenPair{
		AccessToken:     access,
		RefreshToken:    refresh,
		AccessExpiresAt: timestamppb.New(exp),
		Member:          m,
	}, nil
}

func (s *Server) LoginWithPassword(ctx context.Context, req *identityv1.LoginWithPasswordRequest) (*identityv1.TokenPair, error) {
	email, ok := normalizeEmail(req.GetEmail())
	if !ok || req.GetPassword() == "" {
		return nil, status.Error(codes.InvalidArgument, "email and password are required")
	}
	bad := status.Error(codes.Unauthenticated, "invalid email or password")

	creds, err := s.store.GetCredentials(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		bcrypt.CompareHashAndPassword(dummyHash, []byte(req.GetPassword())) // same work, same timing
		return nil, bad
	}
	if err != nil {
		log.Printf("login: %v", err)
		return nil, status.Error(codes.Internal, "could not sign in")
	}
	if creds.PasswordHash == "" ||
		bcrypt.CompareHashAndPassword([]byte(creds.PasswordHash), []byte(req.GetPassword())) != nil {
		return nil, bad
	}
	if !creds.EmailVerified {
		return nil, status.Error(codes.FailedPrecondition, "verify your email first")
	}
	if !creds.IsActive {
		return nil, status.Error(codes.PermissionDenied, "account is deactivated")
	}

	m, err := s.store.GetMember(ctx, creds.ID)
	if err != nil {
		return nil, status.Error(codes.Internal, "could not sign in")
	}
	pair, err := s.issuePair(ctx, m)
	if err != nil {
		log.Printf("login: issue tokens: %v", err)
		return nil, status.Error(codes.Internal, "could not sign in")
	}
	return pair, nil
}

func (s *Server) ValidateToken(ctx context.Context, req *identityv1.ValidateTokenRequest) (*identityv1.ValidateTokenResponse, error) {
	c, err := s.tokens.Verify(req.GetToken())
	if err != nil {
		reason := "invalid"
		if errors.Is(err, jwt.ErrTokenExpired) {
			reason = "expired"
		}
		return &identityv1.ValidateTokenResponse{Valid: false, Reason: reason}, nil
	}

	// The signature is fine. Also check the member was not deactivated since.
	m, err := s.store.GetMember(ctx, c.Subject)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !m.IsActive) {
		return &identityv1.ValidateTokenResponse{Valid: false, Reason: "deactivated"}, nil
	}
	if err != nil {
		return nil, status.Error(codes.Internal, "could not validate token")
	}
	return &identityv1.ValidateTokenResponse{
		Valid: true,
		Claims: &identityv1.TokenClaims{
			Sub: c.Subject, IsAdmin: c.IsAdmin, IsBot: c.IsBot, Scopes: c.Scopes,
			Iat: c.IssuedAt.Unix(), Exp: c.ExpiresAt.Unix(), Kid: c.Kid,
		},
	}, nil
}

func (s *Server) GetSigningKeys(ctx context.Context, _ *identityv1.GetSigningKeysRequest) (*identityv1.GetSigningKeysResponse, error) {
	rows, err := s.store.ListKeys(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, "could not load keys")
	}
	out := &identityv1.GetSigningKeysResponse{}
	for _, k := range rows {
		key := &identityv1.SigningKey{Kid: k.Kid, Algorithm: k.Algorithm, PublicKeyPem: k.PublicKeyPEM}
		if k.RetiredAt != nil {
			key.RetiredAt = timestamppb.New(*k.RetiredAt)
		}
		out.Keys = append(out.Keys, key)
	}
	return out, nil
}