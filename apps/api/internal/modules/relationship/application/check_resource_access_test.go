package application

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/domain"
)

type accessFactsReaderFunc func(
	ctx context.Context,
	actorUserID uuid.UUID,
	organizationID uuid.UUID,
	resourceID uuid.UUID,
) (domain.AccessFacts, error)

var _ AccessFactsReader = accessFactsReaderFunc(nil)

func (f accessFactsReaderFunc) ReadForActor(
	ctx context.Context,
	actorUserID uuid.UUID,
	organizationID uuid.UUID,
	resourceID uuid.UUID,
) (domain.AccessFacts, error) {
	return f(
		ctx,
		actorUserID,
		organizationID,
		resourceID,
	)
}

func TestCheckResourceAccess(t *testing.T) {
	input := CheckResourceAccessInput{
		ActorUserID:    uuid.New(),
		OrganizationID: uuid.New(),
		ResourceID:     uuid.New(),
		Action:         domain.ActionRead,
	}

	readerErr := errors.New("database unavailable")

	tests := []struct {
		name    string
		action  domain.Action
		facts   domain.AccessFacts
		readErr error
		want    bool
		wantErr error
	}{
		{
			name:   "direct viewer can read",
			action: domain.ActionRead,
			facts: domain.AccessFacts{
				ActiveMember:      true,
				ResourceExists:    true,
				HasResourceAccess: true,
				DirectRelations: []domain.Relation{
					domain.RelationViewer,
				},
			},
			want: true,
		},
		{
			name:   "direct viewer cannot write",
			action: domain.ActionWrite,
			facts: domain.AccessFacts{
				ActiveMember:      true,
				ResourceExists:    true,
				HasResourceAccess: true,
				DirectRelations: []domain.Relation{
					domain.RelationViewer,
				},
			},
		},
		{
			name:   "inherited editor can write",
			action: domain.ActionWrite,
			facts: domain.AccessFacts{
				ActiveMember:      true,
				ResourceExists:    true,
				HasResourceAccess: true,
				AncestorRelations: []domain.Relation{
					domain.RelationEditor,
				},
			},
			want: true,
		},
		{
			name:   "admin can delete",
			action: domain.ActionDelete,
			facts: domain.AccessFacts{
				ActiveMember:     true,
				ResourceExists:   true,
				HasResourceAdmin: true,
			},
			want: true,
		},
		{
			name:   "missing resource denies admin",
			action: domain.ActionRead,
			facts: domain.AccessFacts{
				ActiveMember:     true,
				HasResourceAdmin: true,
			},
		},
		{
			name:   "missing RBAC gate denies owner",
			action: domain.ActionRead,
			facts: domain.AccessFacts{
				ActiveMember:   true,
				ResourceExists: true,
				IsDirectOwner:  true,
			},
		},
		{
			name:   "invalid facts deny admin",
			action: domain.ActionRead,
			facts: domain.AccessFacts{
				ActiveMember:     true,
				ResourceExists:   true,
				HasResourceAdmin: true,
				DirectRelations: []domain.Relation{
					domain.RelationOwner,
				},
			},
			wantErr: domain.ErrInvalidRelation,
		},
		{
			name:   "reader error fails closed",
			action: domain.ActionRead,
			facts: domain.AccessFacts{
				ActiveMember:     true,
				ResourceExists:   true,
				HasResourceAdmin: true,
			},
			readErr: readerErr,
			wantErr: readerErr,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0

			reader := accessFactsReaderFunc(
				func(
					ctx context.Context,
					actorUserID uuid.UUID,
					organizationID uuid.UUID,
					resourceID uuid.UUID,
				) (domain.AccessFacts, error) {
					calls++

					if actorUserID != input.ActorUserID ||
						organizationID != input.OrganizationID ||
						resourceID != input.ResourceID {
						t.Fatal("unexpected reader arguments")
					}

					return tc.facts, tc.readErr
				},
			)

			service := NewCheckResourceAccessService(
				reader,
			)

			request := input
			request.Action = tc.action

			allowed, err := service.Execute(
				context.Background(),
				request,
			)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf(
					"expected error %v, got %v",
					tc.wantErr,
					err,
				)
			}

			if allowed != tc.want {
				t.Fatalf(
					"expected allowed=%t, got %t",
					tc.want,
					allowed,
				)
			}

			if calls != 1 {
				t.Fatalf(
					"expected one reader call, got %d",
					calls,
				)
			}
		})
	}
}

func TestCheckResourceAccessInvalidInput(t *testing.T) {
	valid := CheckResourceAccessInput{
		ActorUserID:    uuid.New(),
		OrganizationID: uuid.New(),
		ResourceID:     uuid.New(),
		Action:         domain.ActionRead,
	}

	tests := []struct {
		name    string
		modify  func(*CheckResourceAccessInput)
		wantErr error
	}{
		{
			name: "missing actor",
			modify: func(input *CheckResourceAccessInput) {
				input.ActorUserID = uuid.Nil
			},
		},
		{
			name: "missing organization",
			modify: func(input *CheckResourceAccessInput) {
				input.OrganizationID = uuid.Nil
			},
		},
		{
			name: "missing resource",
			modify: func(input *CheckResourceAccessInput) {
				input.ResourceID = uuid.Nil
			},
		},
		{
			name: "invalid action",
			modify: func(input *CheckResourceAccessInput) {
				input.Action = domain.Action("unknown")
			},
			wantErr: domain.ErrInvalidAction,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reader := accessFactsReaderFunc(
				func(
					context.Context,
					uuid.UUID,
					uuid.UUID,
					uuid.UUID,
				) (domain.AccessFacts, error) {
					t.Fatal("reader must not be called")
					return domain.AccessFacts{}, nil
				},
			)

			service := NewCheckResourceAccessService(
				reader,
			)

			input := valid
			tc.modify(&input)

			allowed, err := service.Execute(
				context.Background(),
				input,
			)

			if allowed || !errors.Is(err, tc.wantErr) {
				t.Fatalf(
					"expected deny with error %v, got %t, %v",
					tc.wantErr,
					allowed,
					err,
				)
			}
		})
	}
}

func TestCheckResourceAccessCanceledContext(t *testing.T) {
	reader := accessFactsReaderFunc(
		func(
			context.Context,
			uuid.UUID,
			uuid.UUID,
			uuid.UUID,
		) (domain.AccessFacts, error) {
			t.Fatal("reader must not be called")
			return domain.AccessFacts{}, nil
		},
	)

	service := NewCheckResourceAccessService(reader)

	ctx, cancel := context.WithCancel(
		context.Background(),
	)
	cancel()

	allowed, err := service.Execute(
		ctx,
		CheckResourceAccessInput{
			ActorUserID:    uuid.New(),
			OrganizationID: uuid.New(),
			ResourceID:     uuid.New(),
			Action:         domain.ActionRead,
		},
	)

	if allowed || !errors.Is(err, context.Canceled) {
		t.Fatalf(
			"expected canceled context, got %t, %v",
			allowed,
			err,
		)
	}
}
