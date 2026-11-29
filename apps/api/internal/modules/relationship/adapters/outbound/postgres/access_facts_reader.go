package postgres

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	authorizationdomain "github.com/livingdolls/scopeguard/apps/api/internal/modules/authorization/domain"
	"github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/application"
	"github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/domain"
)

type AccessFactsReader struct {
	pool *pgxpool.Pool
}

var _ application.AccessFactsReader = (*AccessFactsReader)(nil)

func NewAccessFactsReader(pool *pgxpool.Pool) *AccessFactsReader {
	return &AccessFactsReader{
		pool: pool,
	}
}

func (a *AccessFactsReader) ReadForActor(ctx context.Context, actorUserID uuid.UUID, organizationID uuid.UUID, resourceID uuid.UUID) (domain.AccessFacts, error) {
	const query = `
		WITH RECURSIVE active_actor AS (
			SELECT
				m.id
			FROM organization_memberships AS m
			JOIN users AS u
				ON u.id = m.user_id
			WHERE m.organization_id = $2
				AND m.user_id = $1
				AND u.status = 'active'
				AND u.email_verified_at IS NOT NULL
		),
		permission_flags AS (
			SELECT
				COALESCE(
					BOOL_OR(rp.permission_code = $4),
					FALSE
				) AS has_resource_access,

				COALESCE(
					BOOL_OR(rp.permission_code = $5),
					FALSE
				) AS has_resource_admin
			FROM active_actor AS a
			JOIN membership_roles AS mr
				ON mr.organization_id = $2
				AND mr.membership_id = a.id
			JOIN role_permissions AS rp
				ON rp.organization_id = mr.organization_id
				AND rp.role_id = mr.role_id
		),
		ancestor_chain AS (
			SELECT
				r.id,
				r.parent_resource_id,
				r.resource_type,
				r.owner_membership_id,
				0 AS depth,
				ARRAY[r.id] AS visited,
				FALSE AS has_cycle,
				FALSE AS invalid_parent_type
			FROM rebac_resources AS r
			WHERE r.organization_id = $2
				AND r.id = $3

			UNION ALL
			
			SELECT
				parent.id,
				parent.parent_resource_id,
				parent.resource_type,
				parent.owner_membership_id,
				chain.depth + 1,
				chain.visited || parent.id,
				parent.id = ANY(chain.visited),
				NOT (
					chain.resource_type IN ('folder', 'document')
					AND parent.resource_type IN ('project', 'folder')
				)
			FROM ancestor_chain AS chain
			JOIN rebac_resources AS parent
				ON parent.organization_id = $2
				AND parent.id = chain.parent_resource_id
			WHERE chain.depth <= $6
				AND NOT chain.has_cycle
		),
		hierarchy_check AS (
			SELECT
				COALESCE(
					BOOL_OR(has_cycle OR invalid_parent_type),
					FALSE
				) AS invalid_graph,
				COALESCE(
					BOOL_OR(depth > $6),
					FALSE
				) AS depth_exceeded
			FROM ancestor_chain
		)

		SELECT
			EXISTS (
				SELECT 1
				FROM active_actor
			),
			EXISTS (
				SELECT 1
					FROM rebac_resources
				WHERE organization_id = $2
					AND id = $3	
			),
			permission_flags.has_resource_access,
			permission_flags.has_resource_admin,
			EXISTS (
				SELECT 1
				FROM rebac_resources AS r
				JOIN  active_actor AS actor
					ON actor.id = r.owner_membership_id
				WHERE r.organization_id = $2
					AND r.id = $3
			),
			ARRAY(
				SELECT rel.relation::TEXT
				FROM rebac_relationships AS rel
				JOIN active_actor AS actor
					ON actor.id = rel.subject_membership_id
				WHERE rel.organization_id = $2
					AND rel.resource_id = $3
				ORDER BY rel.relation
			),
			hierarchy_check.invalid_graph,
			hierarchy_check.depth_exceeded,
			ARRAY(
				SELECT rel.relation::TEXT AS relation
				FROM ancestor_chain AS chain
				JOIN rebac_relationships AS rel
					ON rel.organization_id = $2
					AND rel.resource_id = chain.id
				JOIN active_actor AS actor
					ON actor.id = rel.subject_membership_id
				WHERE chain.depth > 0

				UNION

				SELECT 'owner'::TEXT AS relation
				FROM ancestor_chain AS chain
				JOIN active_actor AS actor
					ON actor.id = chain.owner_membership_id
				WHERE chain.depth > 0
				ORDER BY relation
			) AS ancestor_relations
		FROM permission_flags
		CROSS JOIN hierarchy_check
	`

	var facts domain.AccessFacts
	var relations []string
	var invalidGraph bool
	var depthExceeded bool
	var ancestorRelations []string

	err := a.pool.QueryRow(
		ctx,
		query,
		actorUserID,
		organizationID,
		resourceID,
		authorizationdomain.PermissionResourceAccess,
		authorizationdomain.PermissionResourceAdmin,
		domain.MaxHierarchyDepth,
	).Scan(
		&facts.ActiveMember,
		&facts.ResourceExists,
		&facts.HasResourceAccess,
		&facts.HasResourceAdmin,
		&facts.IsDirectOwner,
		&relations,
		&invalidGraph,
		&depthExceeded,
		&ancestorRelations,
	)

	if err != nil {
		return domain.AccessFacts{}, fmt.Errorf("read base access facts: %w", err)
	}

	if invalidGraph {
		return domain.AccessFacts{}, fmt.Errorf("invalid resource ancestor graph %w", domain.ErrInvalidParent)
	}

	if depthExceeded {
		return domain.AccessFacts{}, fmt.Errorf("resource hierarchy exceeds maximum depth: %w", domain.ErrInvalidHierarchyDepth)
	}

	facts.DirectRelations = make([]domain.Relation, 0, len(relations))

	for _, value := range relations {
		relation := domain.Relation(value)

		if !relation.Grantable() {
			return domain.AccessFacts{}, fmt.Errorf("unexpected direct relation %q: %w", value, domain.ErrInvalidRelation)
		}

		facts.DirectRelations = append(facts.DirectRelations, relation)
	}

	facts.AncestorRelations = make([]domain.Relation, 0, len(ancestorRelations))

	for _, value := range ancestorRelations {
		relation := domain.Relation(value)

		if !relation.Valid() {
			return domain.AccessFacts{}, fmt.Errorf("unexpected ancestor relation %q: %w", value, domain.ErrInvalidRelation)
		}

		facts.AncestorRelations = append(facts.AncestorRelations, relation)
	}

	return facts, nil
}
