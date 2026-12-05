package application

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/domain"
)

type CheckResourceAccessInput struct {
	ActorUserID    uuid.UUID
	OrganizationID uuid.UUID
	ResourceID     uuid.UUID
	Action         domain.Action
}

type ResourceAccessChecker interface {
	Execute(ctx context.Context, input CheckResourceAccessInput) (bool, error)
}

type CheckResourceAccessService struct {
	reader AccessFactsReader
}

var _ ResourceAccessChecker = (*CheckResourceAccessService)(nil)

func NewCheckResourceAccessService(reader AccessFactsReader) *CheckResourceAccessService {
	return &CheckResourceAccessService{
		reader: reader,
	}
}

func (c *CheckResourceAccessService) Execute(ctx context.Context, input CheckResourceAccessInput) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}

	if !input.Action.Valid() {
		return false, domain.ErrInvalidAction
	}

	if input.ActorUserID == uuid.Nil || input.OrganizationID == uuid.Nil || input.ResourceID == uuid.Nil {
		return false, nil
	}

	facts, err := c.reader.ReadForActor(ctx, input.ActorUserID, input.OrganizationID, input.ResourceID)
	if err != nil {
		return false, fmt.Errorf("read resource facts: %w", err)
	}

	return domain.EvaluateAccess(facts, input.Action)
}
