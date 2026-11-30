package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/mail"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	identityv1 "github.com/Triptee314/forge-identity/gen/forge/identity/v1"
	"github.com/Triptee314/forge-identity/internal/store"
)

const otpTTL = 10 * time.Minute

func normalizeEmail(s string) (string, bool) {
	addr, err := mail.ParseAddress(strings.TrimSpace(s))
	if err != nil {
		return "", false
	}
	return strings.ToLower(addr.Address), true
}

func newOTP() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func (s *Server) hashOTP(code string) string {
	h := hmac.New(sha256.New, s.otpSecret)
	h.Write([]byte(code))
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Server) RegisterWithEmail(ctx context.Context, req *identityv1.RegisterWithEmailRequest) (*identityv1.RegisterWithEmailResponse, error) {
	email, ok := normalizeEmail(req.GetEmail())
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid email")
	}
	name := strings.TrimSpace(req.GetFullName())
	if name == "" || len(name) > 150 {
		return nil, status.Error(codes.InvalidArgument, "full_name is required (max 150 characters)")
	}
	pw := req.GetPassword()
	if len(pw) < 8 || len(pw) > 72 { // bcrypt only reads the first 72 bytes
		return nil, status.Error(codes.InvalidArgument, "password must be 8 to 72 characters")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return nil, status.Error(codes.Internal, "could not process password")
	}
	id, err := s.store.CreateUnverifiedMember(ctx, email, name, string(hash))
	if errors.Is(err, store.ErrEmailTaken) {
		return nil, status.Error(codes.AlreadyExists, "email already registered")
	}
	if err != nil {
		log.Printf("register: %v", err)
		return nil, status.Error(codes.Internal, "could not create account")
	}

	code, err := newOTP()
	if err != nil {
		return nil, status.Error(codes.Internal, "could not create code")
	}
	if err := s.store.SaveOTP(ctx, id, s.hashOTP(code), otpTTL); err != nil {
		log.Printf("register: save otp: %v", err)
		return nil, status.Error(codes.Internal, "could not create code")
	}
	if err := s.mailer.SendOTP(email, code); err != nil {
		log.Printf("register: send mail: %v", err)
		return nil, status.Error(codes.Unavailable, "could not send the verification email")
	}
	return &identityv1.RegisterWithEmailResponse{OtpSent: true}, nil
}

func (s *Server) VerifyOtp(ctx context.Context, req *identityv1.VerifyOtpRequest) (*identityv1.TokenPair, error) {
	email, ok := normalizeEmail(req.GetEmail())
	otp := strings.TrimSpace(req.GetOtp())
	if !ok || len(otp) != 6 {
		return nil, status.Error(codes.InvalidArgument, "email and a 6-digit code are required")
	}

	id, err := s.store.VerifyOTP(ctx, email, s.hashOTP(otp))
	switch {
	case errors.Is(err, store.ErrNoOTP), errors.Is(err, store.ErrOTPInvalid):
		return nil, status.Error(codes.InvalidArgument, "invalid code")
	case errors.Is(err, store.ErrOTPExpired):
		return nil, status.Error(codes.FailedPrecondition, "code expired, register again to get a new one")
	case errors.Is(err, store.ErrTooManyAttempts):
		return nil, status.Error(codes.ResourceExhausted, "too many attempts, register again to get a new code")
	case err != nil:
		log.Printf("verify otp: %v", err)
		return nil, status.Error(codes.Internal, "could not verify code")
	}

	m, err := s.store.GetMember(ctx, id)
	if err != nil {
		return nil, status.Error(codes.Internal, "could not load member")
	}
		pair, err := s.issuePair(ctx, m)
	if err != nil {
		log.Printf("verify otp: issue tokens: %v", err)
		return nil, status.Error(codes.Internal, "could not sign in")
	}
	return pair, nil
}