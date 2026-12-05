package application

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/domain"
)

var (
	ErrInvalidActorUserID        = errors.New("invalid actor user id")
	ErrResourceCreationForbidden = errors.New("resource creation is forbidden")
	ErrResourceAlreadyExists     = errors.New("resource already exists")
)

type RegisterResourceInput struct {
	ActorUserID    uuid.UUID
	OrganizationID uuid.UUID
	Type           domain.ResourceType
	ExternalKey    string
	ParentID       uuid.UUID
}

type RegisterResourceOutput struct {
	ID                uuid.UUID
	OrganizationID    uuid.UUID
	Type              domain.ResourceType
	ExternalKey       string
	ParentID          uuid.UUID
	OwnerMembershipID uuid.UUID
	Version           int64
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

type RegisterResourceCommand struct {
	Input RegisterResourceInput
	ID    uuid.UUID
	Now   time.Time
}

type RegisterResource interface {
	Execute(ctx context.Context, input RegisterResourceInput) (RegisterResourceOutput, error)
}

type RegisterResourceService struct {
	repository ResourceRegistrationRepository
}

var _ RegisterResource = (*RegisterResourceService)(nil)

func NewRegisterResourceService(repository ResourceRegistrationRepository) *RegisterResourceService {
	return &RegisterResourceService{
		repository: repository,
	}
}

func (s *RegisterResourceService) Execute(ctx context.Context, input RegisterResourceInput) (RegisterResourceOutput, error) {
	if err := ctx.Err(); err != nil {
		return RegisterResourceOutput{}, err
	}

	if input.ActorUserID == uuid.Nil {
		return RegisterResourceOutput{}, ErrInvalidActorUserID
	}

	if input.OrganizationID == uuid.Nil {
		return RegisterResourceOutput{}, domain.ErrInvalidOrganizationID
	}

	if !input.Type.Valid() {
		return RegisterResourceOutput{}, domain.ErrInvalidResourceType
	}

	if !domain.ValidExternalKey(input.ExternalKey) {
		return RegisterResourceOutput{}, domain.ErrInvalidExternalKey
	}

	if input.Type == domain.ResourceProject {
		if input.ParentID != uuid.Nil {
			return RegisterResourceOutput{}, domain.ErrInvalidParent
		}

	} else if input.ParentID == uuid.Nil {
		return RegisterResourceOutput{}, domain.ErrInvalidParent
	}

	command := RegisterResourceCommand{
		Input: input,
		ID:    uuid.New(),
		Now:   time.Now().UTC(),
	}

	resource, err := s.repository.Register(ctx, command)

	if err != nil {
		return RegisterResourceOutput{}, fmt.Errorf("register resource: %w", err)
	}

	if resource == nil {
		return RegisterResourceOutput{}, errors.New("register resource: repository returned nil resource")
	}

	return RegisterResourceOutput{
		ID:                resource.ID(),
		OrganizationID:    resource.OrganizationID(),
		Type:              resource.Type(),
		ExternalKey:       resource.ExternalKey(),
		ParentID:          resource.ParentID(),
		OwnerMembershipID: resource.OwnerMembershipID(),
		Version:           resource.Version(),
		CreatedAt:         resource.CreatedAt(),
		UpdatedAt:         resource.UpdatedAt(),
	}, nil
}
