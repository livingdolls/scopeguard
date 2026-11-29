//go:build integration

package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"slices"

	"github.com/google/uuid"

	relationshipdomain "github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/domain"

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

func TestReBACDirectRelationshipFacts(t *testing.T) {
	ctx, pool, input := setupRoleAssignment(t)

	memberUserID := membershipUserID(
		t,
		pool,
		input.OrganizationID,
		input.MembershipID,
	)

	var ownerMembershipID uuid.UUID

	err := pool.QueryRow(
		ctx,
		`SELECT id
         FROM organization_memberships
         WHERE organization_id = $1
           AND user_id = $2`,
		input.OrganizationID,
		input.ActorUserID,
	).Scan(&ownerMembershipID)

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
		input.OrganizationID,
		uuid.NewString(),
		ownerMembershipID,
	).Scan(&resourceID)

	if err != nil {
		t.Fatal(err)
	}

	reader := relationshippostgres.NewAccessFactsReader(pool)

	read := func(userID uuid.UUID) relationshipdomain.AccessFacts {
		t.Helper()

		facts, err := reader.ReadForActor(
			ctx,
			userID,
			input.OrganizationID,
			resourceID,
		)
		if err != nil {
			t.Fatal(err)
		}

		return facts
	}

	// The organization owner is the direct resource owner.
	owner := read(input.ActorUserID)

	if !owner.IsDirectOwner {
		t.Fatal("expected direct owner")
	}

	if len(owner.DirectRelations) != 0 {
		t.Fatal("ownership must not become a grant tuple")
	}

	// A regular member has no relationship initially.
	member := read(memberUserID)

	if member.IsDirectOwner ||
		len(member.DirectRelations) != 0 {
		t.Fatal("unexpected member relationship")
	}

	// Grant viewer.
	_, err = pool.Exec(
		ctx,
		`INSERT INTO rebac_relationships (
            organization_id,
            resource_id,
            subject_membership_id,
            relation
        ) VALUES ($1, $2, $3, 'viewer')`,
		input.OrganizationID,
		resourceID,
		input.MembershipID,
	)
	if err != nil {
		t.Fatal(err)
	}

	member = read(memberUserID)

	if !slices.Equal(
		member.DirectRelations,
		[]relationshipdomain.Relation{
			relationshipdomain.RelationViewer,
		},
	) {
		t.Fatalf(
			"expected viewer, got %v",
			member.DirectRelations,
		)
	}

	allowed, err := relationshipdomain.EvaluateAccess(
		member,
		relationshipdomain.ActionRead,
	)

	if err != nil || !allowed {
		t.Fatalf("viewer should read: %v", err)
	}

	allowed, err = relationshipdomain.EvaluateAccess(
		member,
		relationshipdomain.ActionWrite,
	)

	if err != nil || allowed {
		t.Fatalf("viewer must not write: %v", err)
	}

	// Grant editor to the same membership.
	_, err = pool.Exec(
		ctx,
		`INSERT INTO rebac_relationships (
            organization_id,
            resource_id,
            subject_membership_id,
            relation
        ) VALUES ($1, $2, $3, 'editor')`,
		input.OrganizationID,
		resourceID,
		input.MembershipID,
	)
	if err != nil {
		t.Fatal(err)
	}

	member = read(memberUserID)

	expected := []relationshipdomain.Relation{
		relationshipdomain.RelationEditor,
		relationshipdomain.RelationViewer,
	}

	if !slices.Equal(member.DirectRelations, expected) {
		t.Fatalf(
			"expected %v, got %v",
			expected,
			member.DirectRelations,
		)
	}

	allowed, err = relationshipdomain.EvaluateAccess(
		member,
		relationshipdomain.ActionWrite,
	)

	if err != nil || !allowed {
		t.Fatalf("editor should write: %v", err)
	}

	// Revoke all direct relationships.
	_, err = pool.Exec(
		ctx,
		`DELETE FROM rebac_relationships
         WHERE organization_id = $1
           AND resource_id = $2
           AND subject_membership_id = $3`,
		input.OrganizationID,
		resourceID,
		input.MembershipID,
	)
	if err != nil {
		t.Fatal(err)
	}

	member = read(memberUserID)

	if len(member.DirectRelations) != 0 {
		t.Fatal("revoked relationships remained visible")
	}

	allowed, err = relationshipdomain.EvaluateAccess(
		member,
		relationshipdomain.ActionRead,
	)

	if err != nil || allowed {
		t.Fatalf("revoked member must not read: %v", err)
	}
}

func TestReBACAncestorHierarchyValidation(t *testing.T) {
	ctx, pool, input := setupRoleAssignment(t)

	var ownerMembershipID uuid.UUID

	err := pool.QueryRow(
		ctx,
		`SELECT id FROM organization_memberships
         WHERE organization_id = $1
           AND user_id = $2`,
		input.OrganizationID,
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
            ) VALUES ($1, $2, $3, $4, $5)
            RETURNING id`,
			input.OrganizationID,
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
	reader := relationshippostgres.NewAccessFactsReader(pool)

	t.Run("valid hierarchy", func(t *testing.T) {
		folder := insertResource("folder", project)
		document := insertResource("document", folder)

		_, err := reader.ReadForActor(
			ctx,
			input.ActorUserID,
			input.OrganizationID,
			document,
		)

		if err != nil {
			t.Fatalf("valid hierarchy rejected: %v", err)
		}
	})

	t.Run("cycle rejected", func(t *testing.T) {
		folderA := insertResource("folder", project)
		folderB := insertResource("folder", folderA)

		// Simulate malformed data inserted by a privileged writer.
		_, err := pool.Exec(
			ctx,
			`UPDATE rebac_resources
             SET parent_resource_id = $1
             WHERE organization_id = $2 AND id = $3`,
			folderB,
			input.OrganizationID,
			folderA,
		)
		if err != nil {
			t.Fatal(err)
		}

		_, err = reader.ReadForActor(
			ctx,
			input.ActorUserID,
			input.OrganizationID,
			folderB,
		)

		if !errors.Is(err, relationshipdomain.ErrInvalidParent) {
			t.Fatalf("expected cycle rejection, got %v", err)
		}
	})

	t.Run("depth nine rejected", func(t *testing.T) {
		current := project

		for range relationshipdomain.MaxHierarchyDepth + 1 {
			current = insertResource("folder", current)
		}

		_, err := reader.ReadForActor(
			ctx,
			input.ActorUserID,
			input.OrganizationID,
			current,
		)

		if !errors.Is(
			err,
			relationshipdomain.ErrInvalidHierarchyDepth,
		) {
			t.Fatalf("expected depth rejection, got %v", err)
		}
	})

	t.Run("maximum depth accepted", func(t *testing.T) {
		current := project

		for range relationshipdomain.MaxHierarchyDepth {
			current = insertResource(
				"folder",
				current,
			)
		}

		facts, err := reader.ReadForActor(
			ctx,
			input.ActorUserID,
			input.OrganizationID,
			current,
		)

		if err != nil {
			t.Fatalf(
				"maximum valid depth rejected: %v",
				err,
			)
		}

		if !facts.ResourceExists || !facts.IsDirectOwner {
			t.Fatalf("unexpected facts: %+v", facts)
		}
	})

	t.Run("document parent rejected", func(t *testing.T) {
		document := insertResource(
			"document",
			project,
		)

		// Deliberately create invalid hierarchy.
		folder := insertResource(
			"folder",
			document,
		)

		_, err := reader.ReadForActor(
			ctx,
			input.ActorUserID,
			input.OrganizationID,
			folder,
		)

		if !errors.Is(
			err,
			relationshipdomain.ErrInvalidParent,
		) {
			t.Fatalf(
				"expected invalid parent error, got %v",
				err,
			)
		}
	})
}

func TestReBACAncestorRelationshipFacts(t *testing.T) {
	ctx, pool, input := setupRoleAssignment(t)

	memberUserID := membershipUserID(
		t,
		pool,
		input.OrganizationID,
		input.MembershipID,
	)

	var ownerMembershipID uuid.UUID

	err := pool.QueryRow(
		ctx,
		`SELECT id
         FROM organization_memberships
         WHERE organization_id = $1
           AND user_id = $2`,
		input.OrganizationID,
		input.ActorUserID,
	).Scan(&ownerMembershipID)

	if err != nil {
		t.Fatal(err)
	}

	// Remove resources before the fixture removes memberships.
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cancel()

		_, err := pool.Exec(
			cleanupCtx,
			`DELETE FROM rebac_resources
             WHERE organization_id = $1`,
			input.OrganizationID,
		)

		if err != nil {
			t.Errorf("cleanup resources: %v", err)
		}
	})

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
			input.OrganizationID,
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
	folder := insertResource("folder", project)
	document := insertResource("document", folder)

	reader := relationshippostgres.NewAccessFactsReader(pool)

	grant := func(
		resourceID uuid.UUID,
		relation relationshipdomain.Relation,
	) {
		t.Helper()

		_, err := pool.Exec(
			ctx,
			`INSERT INTO rebac_relationships (
                organization_id,
                resource_id,
                subject_membership_id,
                relation
            )
            VALUES ($1, $2, $3, $4)`,
			input.OrganizationID,
			resourceID,
			input.MembershipID,
			string(relation),
		)

		if err != nil {
			t.Fatal(err)
		}
	}

	check := func(
		expected []relationshipdomain.Relation,
		wantRead bool,
		wantWrite bool,
	) {
		t.Helper()

		facts, err := reader.ReadForActor(
			ctx,
			memberUserID,
			input.OrganizationID,
			document,
		)

		if err != nil {
			t.Fatal(err)
		}

		if !facts.ActiveMember ||
			!facts.ResourceExists ||
			!facts.HasResourceAccess ||
			facts.HasResourceAdmin ||
			facts.IsDirectOwner ||
			len(facts.DirectRelations) != 0 {
			t.Fatalf("unexpected base facts: %+v", facts)
		}

		if !slices.Equal(
			facts.AncestorRelations,
			expected,
		) {
			t.Fatalf(
				"expected ancestors %v, got %v",
				expected,
				facts.AncestorRelations,
			)
		}

		tests := []struct {
			action relationshipdomain.Action
			want   bool
		}{
			{relationshipdomain.ActionRead, wantRead},
			{relationshipdomain.ActionWrite, wantWrite},
			{relationshipdomain.ActionShare, false},
			{relationshipdomain.ActionDelete, false},
			{relationshipdomain.ActionTransfer, false},
		}

		for _, tc := range tests {
			allowed, err := relationshipdomain.EvaluateAccess(
				facts,
				tc.action,
			)

			if err != nil || allowed != tc.want {
				t.Fatalf(
					"action %s: expected %t, got %t, err=%v",
					tc.action,
					tc.want,
					allowed,
					err,
				)
			}
		}
	}

	// No relationships: deny all actions.
	check(nil, false, false)

	// Viewer inherited from the grandparent.
	grant(project, relationshipdomain.RelationViewer)

	check(
		[]relationshipdomain.Relation{
			relationshipdomain.RelationViewer,
		},
		true,
		false,
	)

	// Duplicate viewer on another ancestor.
	grant(folder, relationshipdomain.RelationViewer)

	check(
		[]relationshipdomain.Relation{
			relationshipdomain.RelationViewer,
		},
		true,
		false,
	)

	// Editor inherited from the immediate parent.
	grant(folder, relationshipdomain.RelationEditor)

	check(
		[]relationshipdomain.Relation{
			relationshipdomain.RelationEditor,
			relationshipdomain.RelationViewer,
		},
		true,
		true,
	)

	// Revoke all inherited grants.
	_, err = pool.Exec(
		ctx,
		`DELETE FROM rebac_relationships
         WHERE organization_id = $1
           AND subject_membership_id = $2`,
		input.OrganizationID,
		input.MembershipID,
	)

	if err != nil {
		t.Fatal(err)
	}

	check(nil, false, false)

	// Make the regular member the owner of the ancestor.
	_, err = pool.Exec(
		ctx,
		`UPDATE rebac_resources
         SET owner_membership_id = $1,
             version = version + 1,
             updated_at = NOW()
         WHERE organization_id = $2
           AND id = $3`,
		input.MembershipID,
		input.OrganizationID,
		project,
	)

	if err != nil {
		t.Fatal(err)
	}

	// Inherited ownership allows read/write,
	// but not share/delete/transfer.
	check(
		[]relationshipdomain.Relation{
			relationshipdomain.RelationOwner,
		},
		true,
		true,
	)
}

func TestReBACTenantIsolation(t *testing.T) {
	ctx, pool, input := setupRoleAssignment(t)

	tenantA := input.OrganizationID

	memberUserID := membershipUserID(
		t,
		pool,
		tenantA,
		input.MembershipID,
	)

	// The same user is a regular member in Tenant A
	// but an organization owner in Tenant B.
	tenantB := createRoleTestOrganization(
		t,
		pool,
		memberUserID,
	)

	insertResource := func(
		organizationID uuid.UUID,
		ownerUserID uuid.UUID,
		kind string,
		parent any,
	) uuid.UUID {
		t.Helper()

		var resourceID uuid.UUID

		err := pool.QueryRow(
			ctx,
			`INSERT INTO rebac_resources (
                organization_id,
                resource_type,
                external_key,
                parent_resource_id,
                owner_membership_id
            )
            SELECT $1, $2, $3, $4, m.id
            FROM organization_memberships AS m
            WHERE m.organization_id = $1
              AND m.user_id = $5
            RETURNING id`,
			organizationID,
			kind,
			uuid.NewString(),
			parent,
			ownerUserID,
		).Scan(&resourceID)

		if err != nil {
			t.Fatal(err)
		}

		return resourceID
	}

	projectA := insertResource(
		tenantA,
		input.ActorUserID,
		"project",
		nil,
	)

	documentA := insertResource(
		tenantA,
		input.ActorUserID,
		"document",
		projectA,
	)

	projectB := insertResource(
		tenantB,
		memberUserID,
		"project",
		nil,
	)

	// Grant permissions only inside Tenant A.
	_, err := pool.Exec(
		ctx,
		`INSERT INTO rebac_relationships (
            organization_id,
            resource_id,
            subject_membership_id,
            relation
        )
        VALUES
            ($1, $2, $4, 'editor'),
            ($1, $3, $4, 'viewer')`,
		tenantA,
		projectA,
		documentA,
		input.MembershipID,
	)

	if err != nil {
		t.Fatal(err)
	}

	reader := relationshippostgres.NewAccessFactsReader(pool)

	tests := []struct {
		name       string
		actor      uuid.UUID
		org        uuid.UUID
		resource   uuid.UUID
		want       relationshipdomain.AccessFacts
		wantRead   bool
		wantWrite  bool
		wantManage bool
	}{
		{
			name:     "member permissions remain tenant scoped",
			actor:    memberUserID,
			org:      tenantA,
			resource: documentA,
			want: relationshipdomain.AccessFacts{
				ActiveMember:      true,
				ResourceExists:    true,
				HasResourceAccess: true,
				DirectRelations: []relationshipdomain.Relation{
					relationshipdomain.RelationViewer,
				},
				AncestorRelations: []relationshipdomain.Relation{
					relationshipdomain.RelationEditor,
				},
			},
			wantRead:  true,
			wantWrite: true,
		},
		{
			name:     "same user is owner in tenant B",
			actor:    memberUserID,
			org:      tenantB,
			resource: projectB,
			want: relationshipdomain.AccessFacts{
				ActiveMember:      true,
				ResourceExists:    true,
				HasResourceAccess: true,
				HasResourceAdmin:  true,
				IsDirectOwner:     true,
			},
			wantRead:   true,
			wantWrite:  true,
			wantManage: true,
		},
		{
			name:     "tenant B admin cannot access tenant A resource",
			actor:    memberUserID,
			org:      tenantB,
			resource: documentA,
			want: relationshipdomain.AccessFacts{
				ActiveMember:      true,
				HasResourceAccess: true,
				HasResourceAdmin:  true,
			},
		},
		{
			name:     "tenant A member cannot access tenant B resource",
			actor:    memberUserID,
			org:      tenantA,
			resource: projectB,
			want: relationshipdomain.AccessFacts{
				ActiveMember:      true,
				HasResourceAccess: true,
			},
		},
		{
			name:     "tenant A owner is not a member of tenant B",
			actor:    input.ActorUserID,
			org:      tenantB,
			resource: projectB,
			want: relationshipdomain.AccessFacts{
				ResourceExists: true,
			},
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

			if facts.ActiveMember != tc.want.ActiveMember ||
				facts.ResourceExists != tc.want.ResourceExists ||
				facts.HasResourceAccess != tc.want.HasResourceAccess ||
				facts.HasResourceAdmin != tc.want.HasResourceAdmin ||
				facts.IsDirectOwner != tc.want.IsDirectOwner ||
				!slices.Equal(
					facts.DirectRelations,
					tc.want.DirectRelations,
				) ||
				!slices.Equal(
					facts.AncestorRelations,
					tc.want.AncestorRelations,
				) {
				t.Fatalf(
					"unexpected facts:\nwant: %+v\ngot:  %+v",
					tc.want,
					facts,
				)
			}

			actions := []struct {
				action relationshipdomain.Action
				want   bool
			}{
				{relationshipdomain.ActionRead, tc.wantRead},
				{relationshipdomain.ActionWrite, tc.wantWrite},
				{relationshipdomain.ActionShare, tc.wantManage},
				{relationshipdomain.ActionDelete, tc.wantManage},
				{relationshipdomain.ActionTransfer, tc.wantManage},
			}

			for _, action := range actions {
				allowed, err := relationshipdomain.EvaluateAccess(
					facts,
					action.action,
				)

				if err != nil || allowed != action.want {
					t.Fatalf(
						"action %s: want %t, got %t, err=%v",
						action.action,
						action.want,
						allowed,
						err,
					)
				}
			}
		})
	}
}
