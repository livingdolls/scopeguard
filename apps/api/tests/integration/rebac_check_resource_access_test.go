//go:build integration

package integration

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	relationshippostgres "github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/adapters/outbound/postgres"
	relationshipapp "github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/application"
	relationshipdomain "github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/domain"
)

func TestReBACCheckResourceAccessService(t *testing.T) {
	ctx, pool, input := setupRoleAssignment(t)

	organizationID := input.OrganizationID

	memberUserID := membershipUserID(
		t,
		pool,
		organizationID,
		input.MembershipID,
	)

	var ownerMembershipID uuid.UUID

	err := pool.QueryRow(
		ctx,
		`SELECT id
         FROM organization_memberships
         WHERE organization_id = $1
           AND user_id = $2`,
		organizationID,
		input.ActorUserID,
	).Scan(&ownerMembershipID)

	if err != nil {
		t.Fatal(err)
	}

	insertResource := func(
		kind string,
		parent any,
	) uuid.UUID {
		t.Helper()

		var id uuid.UUID

		err := pool.QueryRow(
			ctx,
			`INSERT INTO rebac_resources (
                organization_id,
                resource_type,
                external_key,
                parent_resource_id,
                owner_membership_id
            )
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id`,
			organizationID,
			kind,
			uuid.NewString(),
			parent,
			ownerMembershipID,
		).Scan(&id)

		if err != nil {
			t.Fatal(err)
		}

		return id
	}

	project := insertResource("project", nil)
	document := insertResource("document", project)

	reader := relationshippostgres.NewAccessFactsReader(pool)

	var service relationshipapp.ResourceAccessChecker = relationshipapp.NewCheckResourceAccessService(reader)

	check := func(
		actorUserID uuid.UUID,
		resourceID uuid.UUID,
		action relationshipdomain.Action,
		want bool,
		wantErr error,
	) {
		t.Helper()

		allowed, err := service.Execute(
			ctx,
			relationshipapp.CheckResourceAccessInput{
				ActorUserID:    actorUserID,
				OrganizationID: organizationID,
				ResourceID:     resourceID,
				Action:         action,
			},
		)

		if allowed != want || !errors.Is(err, wantErr) {
			t.Fatalf(
				"action %s: want allowed=%t, err=%v; got allowed=%t, err=%v",
				action,
				want,
				wantErr,
				allowed,
				err,
			)
		}
	}

	execOne := func(query string, args ...any) {
		t.Helper()

		result, err := pool.Exec(ctx, query, args...)
		if err != nil {
			t.Fatal(err)
		}

		if result.RowsAffected() != 1 {
			t.Fatalf(
				"expected one affected row, got %d",
				result.RowsAffected(),
			)
		}
	}

	const grantQuery = `
        INSERT INTO rebac_relationships (
            organization_id,
            resource_id,
            subject_membership_id,
            relation
        )
        VALUES ($1, $2, $3, $4)
    `

	// 1. Member without relationships is denied.
	check(
		memberUserID,
		document,
		relationshipdomain.ActionRead,
		false,
		nil,
	)

	// 2. Grant a direct viewer relationship.
	execOne(
		grantQuery,
		organizationID,
		document,
		input.MembershipID,
		"viewer",
	)

	check(
		memberUserID,
		document,
		relationshipdomain.ActionRead,
		true,
		nil,
	)

	check(
		memberUserID,
		document,
		relationshipdomain.ActionWrite,
		false,
		nil,
	)

	// 3. Grant editor on the parent resource.
	execOne(
		grantQuery,
		organizationID,
		project,
		input.MembershipID,
		"editor",
	)

	check(
		memberUserID,
		document,
		relationshipdomain.ActionWrite,
		true,
		nil,
	)

	check(
		memberUserID,
		document,
		relationshipdomain.ActionShare,
		false,
		nil,
	)

	// 4. Organization owner has administrative access.
	check(
		input.ActorUserID,
		document,
		relationshipdomain.ActionDelete,
		true,
		nil,
	)

	// 5. Even an admin cannot access a missing resource.
	check(
		input.ActorUserID,
		uuid.New(),
		relationshipdomain.ActionRead,
		false,
		nil,
	)

	// 6. Revoke the inherited editor relationship.
	execOne(
		`DELETE FROM rebac_relationships
         WHERE organization_id = $1
           AND resource_id = $2
           AND subject_membership_id = $3
           AND relation = 'editor'`,
		organizationID,
		project,
		input.MembershipID,
	)

	check(
		memberUserID,
		document,
		relationshipdomain.ActionWrite,
		false,
		nil,
	)

	// Direct viewer still allows read.
	check(
		memberUserID,
		document,
		relationshipdomain.ActionRead,
		true,
		nil,
	)

	// 7. Malformed hierarchy must fail closed.
	invalidFolder := insertResource(
		"folder",
		document,
	)

	check(
		input.ActorUserID,
		invalidFolder,
		relationshipdomain.ActionRead,
		false,
		relationshipdomain.ErrInvalidParent,
	)
}
