package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log"
	"strings"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	identityv1 "github.com/Triptee314/forge-identity/gen/forge/identity/v1"
	"github.com/Triptee314/forge-identity/internal/store"
	"github.com/Triptee314/forge-identity/internal/tokens"
)

// ---- who is calling? ----

func header(ctx context.Context, key string) string {
	md, _ := metadata.FromIncomingContext(ctx)
	if v := md.Get(key); len(v) > 0 {
		return v[0]
	}
	return ""
}

func (s *Server) caller(ctx context.Context) (*tokens.Claims, error) {
	raw := strings.TrimPrefix(header(ctx, "authorization"), "Bearer ")
	c, err := s.tokens.Verify(raw)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "sign in required")
	}
	return c, nil
}

func (s *Server) requireAdmin(ctx context.Context) (*tokens.Claims, error) {
	c, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.IsAdmin {
		return nil, status.Error(codes.PermissionDenied, "admin only")
	}
	return c, nil
}

// requireService lets only trusted services (the MCP service) call certain methods.
func (s *Server) requireService(ctx context.Context) error {
	got := header(ctx, "x-service-secret")
	if s.ServiceSecret == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.ServiceSecret)) != 1 {
		return status.Error(codes.PermissionDenied, "not allowed")
	}
	return nil
}

func validID(id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return status.Error(codes.InvalidArgument, "member_id must be a UUID")
	}
	return nil
}

func hashRefresh(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ---- refresh and logout ----

func (s *Server) RefreshToken(ctx context.Context, req *identityv1.RefreshTokenRequest) (*identityv1.TokenPair, error) {
	if req.GetRefreshToken() == "" {
		return nil, status.Error(codes.InvalidArgument, "refresh_token is required")
	}
	id, err := s.store.ConsumeSession(ctx, hashRefresh(req.GetRefreshToken()))
	if errors.Is(err, store.ErrInvalidSession) {
		return nil, status.Error(codes.Unauthenticated, "session expired, sign in again")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, "could not refresh")
	}
	m, err := s.store.GetMember(ctx, id)
	if err != nil {
		return nil, status.Error(codes.Internal, "could not refresh")
	}
	if !m.IsActive {
		return nil, status.Error(codes.PermissionDenied, "account is deactivated")
	}
	pair, err := s.issuePair(ctx, m)
	if err != nil {
		log.Printf("refresh: %v", err)
		return nil, status.Error(codes.Internal, "could not refresh")
	}
	return pair, nil
}

func (s *Server) Logout(ctx context.Context, req *identityv1.LogoutRequest) (*identityv1.LogoutResponse, error) {
	if req.GetRefreshToken() != "" {
		if err := s.store.RevokeSession(ctx, hashRefresh(req.GetRefreshToken())); err != nil {
			return nil, status.Error(codes.Internal, "could not sign out")
		}
	}
	return &identityv1.LogoutResponse{}, nil
}

// ---- lookups (called by other services) ----

func (s *Server) MemberExists(ctx context.Context, req *identityv1.MemberExistsRequest) (*identityv1.MemberExistsResponse, error) {
	if err := validID(req.GetMemberId()); err != nil {
		return nil, err
	}
	exists, active, err := s.store.MemberExists(ctx, req.GetMemberId())
	if err != nil {
		return nil, status.Error(codes.Internal, "lookup failed")
	}
	return &identityv1.MemberExistsResponse{Exists: exists, IsActive: active}, nil
}

func (s *Server) BatchGetMembers(ctx context.Context, req *identityv1.BatchGetMembersRequest) (*identityv1.BatchGetMembersResponse, error) {
	ids := req.GetMemberIds()
	if len(ids) > 100 {
		return nil, status.Error(codes.InvalidArgument, "at most 100 ids per call")
	}
	for _, id := range ids {
		if err := validID(id); err != nil {
			return nil, err
		}
	}
	ms, err := s.store.GetMembers(ctx, ids)
	if err != nil {
		return nil, status.Error(codes.Internal, "lookup failed")
	}
	return &identityv1.BatchGetMembersResponse{Members: ms}, nil
}

func (s *Server) ListMemberSummaries(ctx context.Context, req *identityv1.ListMemberSummariesRequest) (*identityv1.ListMemberSummariesResponse, error) {
	size := int(req.GetPageSize())
	if size <= 0 || size > 500 {
		size = 100
	}
	list, err := s.store.ListSummaries(ctx, req.GetPageToken(), size)
	if err != nil {
		return nil, status.Error(codes.Internal, "lookup failed")
	}
	out := &identityv1.ListMemberSummariesResponse{Members: list}
	if len(list) == size {
		out.NextPageToken = list[len(list)-1].Id // the last id is where the next page starts
	}
	return out, nil
}

// ---- changes ----

func (s *Server) UpdateMember(ctx context.Context, req *identityv1.UpdateMemberRequest) (*identityv1.Member, error) {
	c, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if err := validID(req.GetMemberId()); err != nil {
		return nil, err
	}
	if c.Subject != req.GetMemberId() && !c.IsAdmin { // you may edit yourself, admins may edit anyone
		return nil, status.Error(codes.PermissionDenied, "not allowed")
	}
	if len(req.GetFullName()) > 150 || len(req.GetAvatarUrl()) > 500 {
		return nil, status.Error(codes.InvalidArgument, "name or avatar is too long")
	}
	err = s.store.UpdateMember(ctx, c.Subject, req.GetMemberId(), strings.TrimSpace(req.GetFullName()), req.GetAvatarUrl())
	if errors.Is(err, store.ErrNotFound) {
		return nil, status.Error(codes.NotFound, "member not found")
	}
	if err != nil {
		log.Printf("update member: %v", err)
		return nil, status.Error(codes.Internal, "could not update member")
	}
	return s.store.GetMember(ctx, req.GetMemberId())
}

func (s *Server) DeactivateMember(ctx context.Context, req *identityv1.DeactivateMemberRequest) (*identityv1.Member, error) {
	c, err := s.requireAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if err := validID(req.GetMemberId()); err != nil {
		return nil, err
	}
	err = s.store.DeactivateMember(ctx, c.Subject, req.GetMemberId(), req.GetReason())
	if errors.Is(err, store.ErrNotFound) {
		return nil, status.Error(codes.NotFound, "member not found")
	}
	if err != nil {
		log.Printf("deactivate: %v", err)
		return nil, status.Error(codes.Internal, "could not deactivate member")
	}
	return s.store.GetMember(ctx, req.GetMemberId())
}

func (s *Server) SetMemberRoles(ctx context.Context, req *identityv1.SetMemberRolesRequest) (*identityv1.Member, error) {
	if _, err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}
	if err := validID(req.GetMemberId()); err != nil {
		return nil, err
	}
	exists, _, err := s.store.MemberExists(ctx, req.GetMemberId())
	if err != nil {
		return nil, status.Error(codes.Internal, "could not set roles")
	}
	if !exists {
		return nil, status.Error(codes.NotFound, "member not found")
	}
	admin := false
	for _, r := range req.GetRoles() {
		if r == identityv1.Role_ROLE_ADMIN {
			admin = true
		}
	}
	if err := s.store.SetAdmin(ctx, req.GetMemberId(), admin); err != nil {
		return nil, status.Error(codes.Internal, "could not set roles")
	}
	return s.store.GetMember(ctx, req.GetMemberId())
}

func (s *Server) CreateBotMember(ctx context.Context, req *identityv1.CreateBotMemberRequest) (*identityv1.CreateBotMemberResponse, error) {
	c, err := s.requireAdmin(ctx)
	if err != nil {
		return nil, err
	}
	name := strings.ToLower(strings.TrimSpace(req.GetName()))
	if len(name) < 3 || len(name) > 60 || strings.ContainsAny(name, " @/") {
		return nil, status.Error(codes.InvalidArgument, "name must be 3-60 characters with no spaces, like triage-agent")
	}
	id, err := s.store.CreateBot(ctx, c.Subject, name)
	if errors.Is(err, store.ErrNameTaken) {
		return nil, status.Error(codes.AlreadyExists, "a bot with that name already exists")
	}
	if err != nil {
		log.Printf("create bot: %v", err)
		return nil, status.Error(codes.Internal, "could not create bot")
	}
	m, err := s.store.GetMember(ctx, id)
	if err != nil {
		return nil, status.Error(codes.Internal, "could not create bot")
	}
	token, _, err := s.tokens.Issue(id, false, true, req.GetScopes())
	if err != nil {
		return nil, status.Error(codes.Internal, "could not create bot")
	}
	return &identityv1.CreateBotMemberResponse{Member: m, AccessToken: token}, nil
}

// IssueTokenForMember is for the MCP service only. It must never be exposed through the gateway.
func (s *Server) IssueTokenForMember(ctx context.Context, req *identityv1.IssueTokenForMemberRequest) (*identityv1.IssueTokenForMemberResponse, error) {
	if err := s.requireService(ctx); err != nil {
		return nil, err
	}
	if err := validID(req.GetMemberId()); err != nil {
		return nil, err
	}
	m, err := s.store.GetMember(ctx, req.GetMemberId())
	if errors.Is(err, store.ErrNotFound) {
		return nil, status.Error(codes.NotFound, "member not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, "could not issue token")
	}
	if !m.IsActive {
		return nil, status.Error(codes.PermissionDenied, "account is deactivated")
	}
	isAdmin := false
	for _, r := range m.Roles {
		if r == identityv1.Role_ROLE_ADMIN {
			isAdmin = true
		}
	}
	token, exp, err := s.tokens.Issue(m.Id, isAdmin, m.IsBot, req.GetScopes())
	if err != nil {
		return nil, status.Error(codes.Internal, "could not issue token")
	}
	return &identityv1.IssueTokenForMemberResponse{AccessToken: token, ExpiresAt: timestamppb.New(exp)}, nil
}
// IssuePipelineToken is for the gateway only. Unlike IssueTokenForMember it can never name
// a member: it always returns the github-bot, with the one scope that bot needs.
func (s *Server) IssuePipelineToken(ctx context.Context, _ *identityv1.IssuePipelineTokenRequest) (*identityv1.IssueTokenForMemberResponse, error) {
	got := header(ctx, "x-pipeline-secret")
	if s.PipelineSecret == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.PipelineSecret)) != 1 {
		return nil, status.Error(codes.PermissionDenied, "not allowed")
	}
	id, err := s.store.BotID(ctx, "github-bot")
	if errors.Is(err, store.ErrNotFound) {
		return nil, status.Error(codes.FailedPrecondition, "github-bot has not been created, run the seed command")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, "could not issue token")
	}
	token, exp, err := s.tokens.Issue(id, false, true, []string{"pipeline:write"})
	if err != nil {
		return nil, status.Error(codes.Internal, "could not issue token")
	}
	return &identityv1.IssueTokenForMemberResponse{AccessToken: token, ExpiresAt: timestamppb.New(exp)}, nil
}