//go:build integration

package postgres

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	authorizationdomain "github.com/livingdolls/scopeguard/apps/api/internal/modules/authorization/domain"
	"github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/application"
)

func TestRegistrationAuthorization(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not configured")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		30*time.Second,
	)
	defer cancel()

	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	create := authorizationdomain.PermissionResourceCreate
	access := authorizationdomain.PermissionResourceAccess
	admin := authorizationdomain.PermissionResourceAdmin

	tests := []struct {
		name        string
		status      string
		verified    bool
		permissions []string
		noMember    bool
		wrongTenant bool
		wantAllowed bool
	}{
		{
			name:        "create and access",
			status:      "active",
			verified:    true,
			permissions: []string{create, access},
			wantAllowed: true,
		},
		{
			name:        "create and admin",
			status:      "active",
			verified:    true,
			permissions: []string{create, admin},
			wantAllowed: true,
		},
		{
			name:        "access without create",
			status:      "active",
			verified:    true,
			permissions: []string{access},
		},
		{
			name:        "admin without create",
			status:      "active",
			verified:    true,
			permissions: []string{admin},
		},
		{
			name:        "create without access or admin",
			status:      "active",
			verified:    true,
			permissions: []string{create},
		},
		{
			name:     "no roles",
			status:   "active",
			verified: true,
		},
		{
			name:        "suspended actor",
			status:      "suspended",
			verified:    true,
			permissions: []string{create, access, admin},
		},
		{
			name:        "unverified actor",
			status:      "pending_verification",
			permissions: []string{create, access},
		},
		{
			name:     "missing membership",
			status:   "active",
			verified: true,
			noMember: true,
		},
		{
			name:        "missing organization",
			status:      "active",
			verified:    true,
			permissions: []string{create, access, admin},
			wrongTenant: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tx, rollback, err := beginRegistrationTx(
				ctx,
				pool,
			)

			if err != nil {
				t.Fatal(err)
			}
			defer rollback()

			organizationID := uuid.New()
			userID := uuid.New()
			membershipID := uuid.New()

			exec := func(query string, args ...any) {
				t.Helper()

				if _, err := tx.Exec(
					ctx, query, args...,
				); err != nil {
					t.Fatal(err)
				}
			}

			exec(
				`INSERT INTO organizations (
                    id, name, slug
                ) VALUES ($1, $2, $3)`,
				organizationID,
				"Registration Test",
				"registration-"+uuid.NewString(),
			)

			exec(
				`INSERT INTO users (
                    id, email, status, email_verified_at
                )
                VALUES (
                    $1, $2, $3,
                    CASE WHEN $4::BOOLEAN
                         THEN NOW()
                         ELSE NULL
                    END
                )`,
				userID,
				uuid.NewString()+"@example.test",
				tc.status,
				tc.verified,
			)

			if !tc.noMember {
				exec(
					`INSERT INTO organization_memberships (
                        id, organization_id, user_id, role
                    )
                    VALUES ($1, $2, $3, 'member')`,
					membershipID,
					organizationID,
					userID,
				)

				// Assign each permission through a separate role.
				for i, permission := range tc.permissions {
					roleID := uuid.New()

					exec(
						`INSERT INTO roles (
                            id, organization_id,
                            name, slug, is_system
                        )
                        VALUES ($1, $2, $3, $4, FALSE)`,
						roleID,
						organizationID,
						fmt.Sprintf("Test Role %d", i),
						fmt.Sprintf("registration_%d", i),
					)

					exec(
						`INSERT INTO membership_roles (
                            organization_id,
                            membership_id,
                            role_id
                        ) VALUES ($1, $2, $3)`,
						organizationID,
						membershipID,
						roleID,
					)

					exec(
						`INSERT INTO role_permissions (
                            organization_id,
                            role_id,
                            permission_code
                        ) VALUES ($1, $2, $3)`,
						organizationID,
						roleID,
						permission,
					)
				}
			}

			targetOrganizationID := organizationID
			if tc.wrongTenant {
				targetOrganizationID = uuid.New()
			}

			got, err := authorizeResourceRegistration(
				ctx,
				tx,
				userID,
				targetOrganizationID,
			)

			if tc.wantAllowed {
				if err != nil {
					t.Fatal(err)
				}

				if got != membershipID {
					t.Fatalf(
						"expected membership %s, got %s",
						membershipID,
						got,
					)
				}

				return
			}

			if !errors.Is(
				err,
				application.ErrResourceCreationForbidden,
			) {
				t.Fatalf(
					"expected forbidden, got %v",
					err,
				)
			}

			if got != uuid.Nil {
				t.Fatalf(
					"denied registration returned membership %s",
					got,
				)
			}
		})
	}
}
