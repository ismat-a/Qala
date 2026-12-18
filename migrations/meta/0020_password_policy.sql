-- Operators opt in per project before a service key can modify password policy.
ALTER TABLE projects
    ADD COLUMN password_policy_version bigint NOT NULL DEFAULT 0 CHECK (password_policy_version >= 0),
    ADD COLUMN password_policy_editable boolean NOT NULL DEFAULT false,
    ADD COLUMN password_signup boolean NOT NULL DEFAULT true,
    ADD COLUMN password_min_chars integer NOT NULL DEFAULT 15 CHECK (password_min_chars BETWEEN 15 AND 128);
