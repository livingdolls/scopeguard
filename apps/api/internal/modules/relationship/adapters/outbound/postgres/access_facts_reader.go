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
		WITH active_actor AS (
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
					BOOL_OR(rp.permission_code = $4)
				) AS has_resource_access,

				COALESCE(
					BOOL_OR(rp.permission_code = $5)
				) AS has_resource_admin,
			FROM active_actor AS a
			JOIN membership_roles AS mr
				ON mr.organization_id = $2
				AND mr.membership_id = a.id
			JOIN role_permissions AS rp
				ON rp.organization_id = mr.organization_id
				AND rp.role_id = mr.role_id
		)
		SELECT
			EXISTS (
				SELECT 1
				FROM rebac_resources
				WHERE organization_id = $2
					AND id = $3
			),
			EXISTS (
				SELECT 1
					FROM rebac_resources
				WHERE organization_id = $2
					AND id = $3	
			),
			permission_flags.has_resource_access,
			permission_flags.has_resource_admin,
		FROM permission_flags
	`

	var facts domain.AccessFacts

	err := a.pool.QueryRow(
		ctx,
		query,
		actorUserID,
		organizationID,
		resourceID,
		authorizationdomain.PermissionResourceAccess,
		authorizationdomain.PermissionResourceAdmin,
	).Scan(
		&facts.ActiveMember,
		&facts.ResourceExists,
		&facts.HasResourceAccess,
		&facts.HasResourceAdmin,
	)

	if err != nil {
		return domain.AccessFacts{}, fmt.Errorf("read base access facts: %w", err)
	}

	return facts, nil
}
