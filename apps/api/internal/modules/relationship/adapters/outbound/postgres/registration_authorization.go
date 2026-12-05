package postgres

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	authorizationdomain "github.com/livingdolls/scopeguard/apps/api/internal/modules/authorization/domain"
	"github.com/livingdolls/scopeguard/apps/api/internal/modules/relationship/application"
)

func beginRegistrationTx(ctx context.Context, pool *pgxpool.Pool) (pgx.Tx, func(), error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel: pgx.ReadCommitted,
	})

	if err != nil {
		return nil, nil, fmt.Errorf("begin registration tx: %w", err)
	}

	rollback := func() {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)

		defer cancel()

		if err := tx.Rollback(rollbackCtx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			log.Printf("rollback registration tx: %v", err)
		}
	}

	return tx, rollback, nil
}

func authorizeResourceRegistration(ctx context.Context, tx pgx.Tx, actorUserID uuid.UUID, organizationID uuid.UUID) (uuid.UUID, error) {
	var tenantID uuid.UUID

	err := tx.QueryRow(
		ctx,
		`
		SELECT id
		FROM organizations
		WHERE id = $1
		FOR UPDATE 
		`,
		organizationID,
	).Scan(&tenantID)

	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, application.ErrResourceCreationForbidden
	}

	if err != nil {
		return uuid.Nil, fmt.Errorf("lock registration organization: %w", err)
	}

	var membershipID uuid.UUID

	err = tx.QueryRow(
		ctx,
		`
		SELECT
		    m.id
		FROM organization_memberships AS m 
		JOIN users AS u 
			ON u.id = m.user_id
		WHERE m.organization_id = $1
			AND m.user_id = $2
			AND u.status = 'active'
			AND u.email_verified_at IS NOT NULL
		FOR SHARE OF m, u
		`,
		organizationID,
		actorUserID,
	).Scan(&membershipID)

	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, application.ErrResourceCreationForbidden
	}

	if err != nil {
		return uuid.Nil, fmt.Errorf("check registration actor membership: %w", err)
	}

	var canCreate bool
	var canAccess bool
	var canAdmin bool

	err = tx.QueryRow(
		ctx,
		`
		SELECT
		    COALESCE(
		        BOOL_OR(rp.permission_code = $3),
		    	FALSE
		    ),
		    COALESCE(
		        BOOL_OR(rp.permission_code = $4),
			    FALSE
		    ),
		    COALESCE(
		        BOOL_OR(rp.permission_code = $5),
			    FALSE
		    )
		FROM membership_roles AS mr
		JOIN role_permissions AS rp
			ON rp.organization_id = mr.organization_id
			AND rp.role_id = mr.role_id
		WHERE mr.organization_id = $1
			AND mr.membership_id = $2
		`,
		organizationID,
		membershipID,
		authorizationdomain.PermissionResourceCreate,
		authorizationdomain.PermissionResourceAccess,
		authorizationdomain.PermissionResourceAdmin,
	).Scan(&canCreate, &canAccess, &canAdmin)

	if err != nil {
		return uuid.Nil, fmt.Errorf("check registration permission: %w", err)
	}

	if !canCreate || (!canAccess && !canAdmin) {
		return uuid.Nil, application.ErrResourceCreationForbidden
	}

	return membershipID, nil
}
