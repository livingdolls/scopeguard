//go:build integration

package integration

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	relationshippostgres "github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/adapters/outbound/postgres"
)

func TestReBACBaseAccessFacts(t *testing.T) {
	pool, _, ownerUserID := setupVerificationUser(t)
	activateRoleTestUser(t, pool, ownerUserID)

	tenantA := createRoleTestOrganization(t, pool, ownerUserID)
	tenantB := createRoleTestOrganization(t, pool, ownerUserID)

	ctx, cancel := context.WithTimeout(
		context.Background(),
		30*time.Second,
	)
	defer cancel()

	createProject := func(organizationID uuid.UUID) uuid.UUID {
		t.Helper()

		var membershipID uuid.UUID

		err := pool.QueryRow(
			ctx,
			`SELECT id
             FROM organization_memberships
             WHERE organization_id = $1
               AND user_id = $2`,
			organizationID,
			ownerUserID,
		).Scan(&membershipID)

		if err != nil {
			t.Fatal(err)
		}

		var resourceID uuid.UUID

		err = pool.QueryRow(
			ctx,
			`INSERT INTO rebac_resources (
                organization_id,
                resource_type,
                external_key,
                owner_membership_id
            )
            VALUES ($1, 'project', $2, $3)
            RETURNING id`,
			organizationID,
			uuid.NewString(),
			membershipID,
		).Scan(&resourceID)

		if err != nil {
			t.Fatal(err)
		}

		return resourceID
	}

	resourceA := createProject(tenantA)
	resourceB := createProject(tenantB)

	reader := relationshippostgres.NewAccessFactsReader(pool)

	tests := []struct {
		name       string
		actor      uuid.UUID
		org        uuid.UUID
		resource   uuid.UUID
		wantMember bool
		wantExists bool
		wantAccess bool
		wantAdmin  bool
	}{
		{
			name:       "active owner",
			actor:      ownerUserID,
			org:        tenantA,
			resource:   resourceA,
			wantMember: true,
			wantExists: true,
			wantAccess: true,
			wantAdmin:  true,
		},
		{
			name:       "cross tenant resource",
			actor:      ownerUserID,
			org:        tenantA,
			resource:   resourceB,
			wantMember: true,
			wantExists: false,
			wantAccess: true,
			wantAdmin:  true,
		},
		{
			name:       "unknown actor",
			actor:      uuid.New(),
			org:        tenantA,
			resource:   resourceA,
			wantMember: false,
			wantExists: true,
			wantAccess: false,
			wantAdmin:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			facts, err := reader.ReadForActor(
				ctx,
				tc.actor,
				tc.org,
				tc.resource,
			)
			if err != nil {
				t.Fatal(err)
			}

			if facts.ActiveMember != tc.wantMember ||
				facts.ResourceExists != tc.wantExists ||
				facts.HasResourceAccess != tc.wantAccess ||
				facts.HasResourceAdmin != tc.wantAdmin {
				t.Fatalf(
					"unexpected base access facts: %+v",
					facts,
				)
			}
		})
	}
}
