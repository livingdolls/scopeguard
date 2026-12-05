-- +goose Up

INSERT INTO permissions (code, resource, action, description)
VALUES ('resource:create','resource', 'create', 'Create organization resource');

-- backfill existing organization owner roles.
INSERT INTO role_permissions (organization_id, role_id, permission_code)
SELECT
    r.organization_id,
    r.id,
    'resource:create'
FROM roles AS r
WHERE r.slug = 'owner'
    AND r.is_system = TRUE
ON CONFLICT (organization_id, role_id, permission_code)
DO NOTHING;

-- +goose Down

DELETE FROM role_permissions
WHERE permission_code = 'resource:create';

DELETE FROM permissions
WHERE code = 'resource:create';
