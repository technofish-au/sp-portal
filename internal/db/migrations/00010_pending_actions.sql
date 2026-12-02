-- +goose Up
-- R9-1 mass-revocation safety: actions whose blast radius exceeds the
-- licence-share cap are staged here until a *second* staff member
-- approves (or anyone rejects). Generic shape — kind scopes the action so
-- future controls (bulk reissue, estate-wide suspend) can reuse it.
CREATE TABLE pending_actions (
  id              CHAR(36)      NOT NULL,
  kind            VARCHAR(64)   NOT NULL,
  target_id       VARCHAR(64)   NOT NULL,
  org_id          CHAR(36)      NOT NULL,
  detail          LONGTEXT      NOT NULL,
  requested_by    CHAR(36)      NOT NULL,
  requested_email VARCHAR(255)  NOT NULL,
  approved_by     CHAR(36)      DEFAULT NULL,
  approved_email  VARCHAR(255)  DEFAULT NULL,
  status          VARCHAR(16)   NOT NULL DEFAULT 'pending',
  created_at      DATETIME(6)   NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  resolved_at     DATETIME(6)   DEFAULT NULL,
  CONSTRAINT pending_actions_pk PRIMARY KEY (id),
  CONSTRAINT pending_actions_status_check CHECK (status IN ('pending', 'approved', 'rejected')),
  CONSTRAINT pending_actions_org_fkey FOREIGN KEY (org_id)
    REFERENCES organisations (id) ON DELETE CASCADE,
  CONSTRAINT pending_actions_requested_fkey FOREIGN KEY (requested_by)
    REFERENCES users (id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE INDEX pending_actions_status_idx ON pending_actions (status, created_at);
CREATE INDEX pending_actions_target_idx ON pending_actions (kind, target_id);
