package application

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/domain"
)

type resourceRegistrationRepositoryFunc func(
	ctx context.Context,
	command RegisterResourceCommand,
) (*domain.Resource, error)

var _ ResourceRegistrationRepository = resourceRegistrationRepositoryFunc(nil)

func (f resourceRegistrationRepositoryFunc) Register(
	ctx context.Context,
	command RegisterResourceCommand,
) (*domain.Resource, error) {
	return f(ctx, command)
}

func TestRegisterResourceSuccess(t *testing.T) {
	input := RegisterResourceInput{
		ActorUserID:    uuid.New(),
		OrganizationID: uuid.New(),
		Type:           domain.ResourceProject,
		ExternalKey:    "erp-system",
	}

	ownerMembershipID := uuid.New()

	var received RegisterResourceCommand
	calls := 0

	repository := resourceRegistrationRepositoryFunc(
		func(
			ctx context.Context,
			command RegisterResourceCommand,
		) (*domain.Resource, error) {
			calls++
			received = command

			if command.Input != input {
				t.Fatal("unexpected registration input")
			}

			if command.ID == uuid.Nil {
				t.Fatal("resource ID was not generated")
			}

			if command.Now.IsZero() {
				t.Fatal("timestamp was not generated")
			}

			if command.Now.Location() != time.UTC {
				t.Fatal("expected UTC timestamp")
			}

			return domain.NewResource(
				domain.NewResourceInput{
					ID:                command.ID,
					OrganizationID:    command.Input.OrganizationID,
					Type:              command.Input.Type,
					ExternalKey:       command.Input.ExternalKey,
					OwnerMembershipID: ownerMembershipID,
					Now:               command.Now,
				},
			)
		},
	)

	service := NewRegisterResourceService(repository)

	output, err := service.Execute(
		context.Background(),
		input,
	)

	if err != nil {
		t.Fatal(err)
	}

	if calls != 1 {
		t.Fatalf(
			"expected one repository call, got %d",
			calls,
		)
	}

	if output.ID != received.ID ||
		output.OrganizationID != input.OrganizationID ||
		output.Type != input.Type ||
		output.ExternalKey != input.ExternalKey ||
		output.ParentID != uuid.Nil ||
		output.OwnerMembershipID != ownerMembershipID ||
		output.Version != 1 ||
		!output.CreatedAt.Equal(received.Now) ||
		!output.UpdatedAt.Equal(received.Now) {
		t.Fatalf("unexpected output: %+v", output)
	}
}

func TestRegisterResourceInvalidInput(t *testing.T) {
	valid := RegisterResourceInput{
		ActorUserID:    uuid.New(),
		OrganizationID: uuid.New(),
		Type:           domain.ResourceProject,
		ExternalKey:    "erp-system",
	}

	tests := []struct {
		name    string
		modify  func(*RegisterResourceInput)
		wantErr error
	}{
		{
			name: "missing actor",
			modify: func(input *RegisterResourceInput) {
				input.ActorUserID = uuid.Nil
			},
			wantErr: ErrInvalidActorUserID,
		},
		{
			name: "missing organization",
			modify: func(input *RegisterResourceInput) {
				input.OrganizationID = uuid.Nil
			},
			wantErr: domain.ErrInvalidOrganizationID,
		},
		{
			name: "invalid resource type",
			modify: func(input *RegisterResourceInput) {
				input.Type = domain.ResourceType("unknown")
			},
			wantErr: domain.ErrInvalidResourceType,
		},
		{
			name: "invalid external key",
			modify: func(input *RegisterResourceInput) {
				input.ExternalKey = "invalid key"
			},
			wantErr: domain.ErrInvalidExternalKey,
		},
		{
			name: "project cannot have parent",
			modify: func(input *RegisterResourceInput) {
				input.ParentID = uuid.New()
			},
			wantErr: domain.ErrInvalidParent,
		},
		{
			name: "folder requires parent",
			modify: func(input *RegisterResourceInput) {
				input.Type = domain.ResourceFolder
			},
			wantErr: domain.ErrInvalidParent,
		},
		{
			name: "document requires parent",
			modify: func(input *RegisterResourceInput) {
				input.Type = domain.ResourceDocument
			},
			wantErr: domain.ErrInvalidParent,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			repository := resourceRegistrationRepositoryFunc(
				func(
					context.Context,
					RegisterResourceCommand,
				) (*domain.Resource, error) {
					t.Fatal("repository must not be called")
					return nil, nil
				},
			)

			service := NewRegisterResourceService(repository)

			input := valid
			tc.modify(&input)

			output, err := service.Execute(
				context.Background(),
				input,
			)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf(
					"expected %v, got %v",
					tc.wantErr,
					err,
				)
			}

			if output != (RegisterResourceOutput{}) {
				t.Fatalf(
					"expected empty output, got %+v",
					output,
				)
			}
		})
	}
}

func TestRegisterResourceRepositoryErrors(t *testing.T) {
	databaseErr := errors.New("database unavailable")

	tests := []error{
		ErrResourceCreationForbidden,
		ErrResourceAlreadyExists,
		domain.ErrInvalidParent,
		domain.ErrInvalidHierarchyDepth,
		databaseErr,
	}

	for _, wantErr := range tests {
		t.Run(wantErr.Error(), func(t *testing.T) {
			repository := resourceRegistrationRepositoryFunc(
				func(
					context.Context,
					RegisterResourceCommand,
				) (*domain.Resource, error) {
					return nil, wantErr
				},
			)

			service := NewRegisterResourceService(repository)

			output, err := service.Execute(
				context.Background(),
				RegisterResourceInput{
					ActorUserID:    uuid.New(),
					OrganizationID: uuid.New(),
					Type:           domain.ResourceFolder,
					ExternalKey:    "finance",
					ParentID:       uuid.New(),
				},
			)

			if !errors.Is(err, wantErr) {
				t.Fatalf(
					"expected %v, got %v",
					wantErr,
					err,
				)
			}

			if output != (RegisterResourceOutput{}) {
				t.Fatalf(
					"expected empty output, got %+v",
					output,
				)
			}
		})
	}
}

func TestRegisterResourceCanceledContext(t *testing.T) {
	repository := resourceRegistrationRepositoryFunc(
		func(
			context.Context,
			RegisterResourceCommand,
		) (*domain.Resource, error) {
			t.Fatal("repository must not be called")
			return nil, nil
		},
	)

	service := NewRegisterResourceService(repository)

	ctx, cancel := context.WithCancel(
		context.Background(),
	)
	cancel()

	output, err := service.Execute(
		ctx,
		RegisterResourceInput{
			ActorUserID:    uuid.New(),
			OrganizationID: uuid.New(),
			Type:           domain.ResourceProject,
			ExternalKey:    "erp-system",
		},
	)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled context, got %v", err)
	}

	if output != (RegisterResourceOutput{}) {
		t.Fatalf("unexpected output: %+v", output)
	}
}
