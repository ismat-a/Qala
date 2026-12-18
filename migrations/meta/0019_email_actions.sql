-- Only digests of the exact address and the random one-time codes are retained.
CREATE TABLE email_actions (
    project_id bigint NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('verify', 'reset')),
    address_hash bytea NOT NULL CHECK (length(address_hash) = 32),
    token_hash bytea CHECK (length(token_hash) = 32),
    tv integer NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT now(),
    confirmed_at timestamptz,
    PRIMARY KEY (project_id, user_id, purpose),
    CHECK (confirmed_at IS NULL OR (purpose = 'verify' AND token_hash IS NULL))
);
