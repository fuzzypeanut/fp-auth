-- Browsers on which an account has signed in. Their failed attempts are counted apart from everybody else's.
CREATE TABLE known_browser (
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    account_id uuid NOT NULL REFERENCES local_account(id),
    -- The password and authenticator that signed in. A row with others is worth nothing.
    credentials bytea NOT NULL CHECK (octet_length(credentials) = 32),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (digest, account_id)
);
CREATE INDEX known_browser_account ON known_browser(account_id);
REVOKE ALL ON known_browser FROM PUBLIC,fp_fp_auth_runtime;
GRANT SELECT,INSERT,DELETE ON known_browser TO fp_fp_auth_runtime;
GRANT UPDATE (digest) ON known_browser TO fp_fp_auth_runtime;
