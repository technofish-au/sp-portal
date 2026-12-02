-- R8-3: support-bundle upload slots + case linking. A POST mints a
-- pending row (path = '') whose one-time PUT target streams the archive;
-- case_ref links a bundle to a support case; name records the client's
-- declared filename so the stored artifact keeps its suffix.

-- +goose Up
ALTER TABLE support_bundles
    ADD COLUMN case_ref  VARCHAR(255) DEFAULT NULL AFTER instance_id,
    ADD COLUMN name      VARCHAR(500) NOT NULL DEFAULT '' AFTER case_ref;

CREATE INDEX support_bundles_expires_idx ON support_bundles (expires_at);
