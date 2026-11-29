//go:build integration

package integration

import (
	"testing"

	"github.com/google/uuid"

	relationshippostgres "github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/adapters/outbound/postgres"
	relationshipdomain "github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/domain"
)

func TestReBACAccessGates(t *testing.T) {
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

	// Inherited editor.
	execOne(
		grantQuery,
		organizationID,
		project,
		input.MembershipID,
		"editor",
	)

	// Direct viewer.
	execOne(
		grantQuery,
		organizationID,
		document,
		input.MembershipID,
		"viewer",
	)

	reader := relationshippostgres.NewAccessFactsReader(pool)

	read := func(userID uuid.UUID) relationshipdomain.AccessFacts {
		t.Helper()

		facts, err := reader.ReadForActor(
			ctx,
			userID,
			organizationID,
			document,
		)

		if err != nil {
			t.Fatal(err)
		}

		return facts
	}

	checkActions := func(
		facts relationshipdomain.AccessFacts,
		wantRead bool,
		wantWrite bool,
		wantManage bool,
	) {
		t.Helper()

		tests := []struct {
			action relationshipdomain.Action
			want   bool
		}{
			{relationshipdomain.ActionRead, wantRead},
			{relationshipdomain.ActionWrite, wantWrite},
			{relationshipdomain.ActionShare, wantManage},
			{relationshipdomain.ActionDelete, wantManage},
			{relationshipdomain.ActionTransfer, wantManage},
		}

		for _, tc := range tests {
			allowed, err := relationshipdomain.EvaluateAccess(
				facts,
				tc.action,
			)

			if err != nil || allowed != tc.want {
				t.Fatalf(
					"action %s: want %t, got %t, err=%v",
					tc.action,
					tc.want,
					allowed,
					err,
				)
			}
		}
	}

	checkInactive := func(userID uuid.UUID) {
		t.Helper()

		facts := read(userID)

		if !facts.ResourceExists ||
			facts.ActiveMember ||
			facts.HasResourceAccess ||
			facts.HasResourceAdmin ||
			facts.IsDirectOwner ||
			len(facts.DirectRelations) != 0 ||
			len(facts.AncestorRelations) != 0 {
			t.Fatalf(
				"unexpected inactive actor facts: %+v",
				facts,
			)
		}

		checkActions(facts, false, false, false)
	}

	// 1. Initial active member.
	member := read(memberUserID)

	if !member.ActiveMember ||
		!member.HasResourceAccess ||
		member.HasResourceAdmin {
		t.Fatalf("unexpected member facts: %+v", member)
	}

	checkActions(member, true, true, false)

	// 2. Suspended member.
	execOne(
		`UPDATE users
         SET status = 'suspended'
         WHERE id = $1`,
		memberUserID,
	)

	checkInactive(memberUserID)

	// Restore active member.
	activateRoleTestUser(t, pool, memberUserID)

	checkActions(
		read(memberUserID),
		true, true, false,
	)

	// 3. Unverified member.
	execOne(
		`UPDATE users
         SET status = 'pending_verification',
             email_verified_at = NULL
         WHERE id = $1`,
		memberUserID,
	)

	checkInactive(memberUserID)

	activateRoleTestUser(t, pool, memberUserID)

	// 4. Suspended organization owner.
	owner := read(input.ActorUserID)

	if !owner.HasResourceAdmin || !owner.IsDirectOwner {
		t.Fatalf("unexpected owner facts: %+v", owner)
	}

	checkActions(owner, true, true, true)

	execOne(
		`UPDATE users
         SET status = 'suspended'
         WHERE id = $1`,
		input.ActorUserID,
	)

	checkInactive(input.ActorUserID)

	activateRoleTestUser(t, pool, input.ActorUserID)

	// 5. Revoke the member's RBAC resource access.
	execOne(
		`DELETE FROM role_permissions AS rp
         USING roles AS r
         WHERE rp.organization_id = r.organization_id
           AND rp.role_id = r.id
           AND r.organization_id = $1
           AND r.slug = 'member'
           AND r.is_system = TRUE
           AND rp.permission_code = 'resource:access'`,
		organizationID,
	)

	member = read(memberUserID)

	if !member.ActiveMember ||
		!member.ResourceExists ||
		member.HasResourceAccess ||
		member.HasResourceAdmin {
		t.Fatalf(
			"unexpected revoked permission facts: %+v",
			member,
		)
	}

	// ReBAC facts still exist, but the RBAC gate is closed.
	if len(member.DirectRelations) != 1 ||
		member.DirectRelations[0] != relationshipdomain.RelationViewer ||
		len(member.AncestorRelations) != 1 ||
		member.AncestorRelations[0] != relationshipdomain.RelationEditor {
		t.Fatalf(
			"relationships should remain intact: %+v",
			member,
		)
	}

	checkActions(member, false, false, false)

	// 6. Remove organization membership.
	execOne(
		`DELETE FROM organization_memberships
         WHERE organization_id = $1
           AND id = $2`,
		organizationID,
		input.MembershipID,
	)

	checkInactive(memberUserID)
}
