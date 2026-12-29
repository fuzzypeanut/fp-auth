-- Only failed attempts stay counted: a successful one gives its count back, so a count can return to zero.
ALTER TABLE auth_budget DROP CONSTRAINT auth_budget_attempts_check;
ALTER TABLE auth_budget ADD CONSTRAINT auth_budget_attempts_check CHECK (attempts >= 0);
