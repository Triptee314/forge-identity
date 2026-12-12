package server

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
    "github.com/Triptee314/forge-identity/internal/tokens"
	identityv1 "github.com/Triptee314/forge-identity/gen/forge/identity/v1"
	"github.com/Triptee314/forge-identity/internal/store"
)

type OTPSender interface {
	SendOTP(to, code string) error
}

type Server struct {
	identityv1.UnimplementedIdentityServiceServer
	store     *store.Store
	mailer    OTPSender
	otpSecret []byte
	tokens    *tokens.Manager
	ServiceSecret string
	PipelineSecret string
}

func New(s *store.Store, m OTPSender, otpSecret []byte,tk *tokens.Manager) *Server {
	return &Server{store: s, mailer: m, otpSecret: otpSecret,tokens: tk}
}

func (s *Server) GetMember(ctx context.Context, req *identityv1.GetMemberRequest) (*identityv1.Member, error) {
	if _, err := uuid.Parse(req.GetMemberId()); err != nil {
		return nil, status.Error(codes.InvalidArgument, "member_id must be a UUID")
	}
	m, err := s.store.GetMember(ctx, req.GetMemberId())
	if errors.Is(err, store.ErrNotFound) {
		return nil, status.Error(codes.NotFound, "member not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, "could not load member")
	}
	return m, nil
}