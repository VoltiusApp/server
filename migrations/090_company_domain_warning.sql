-- What the owners still have to be told about the domain; NULL once the email is sent.
ALTER TABLE team_sso_domains ADD COLUMN owed_warning TEXT CHECK (owed_warning IN ('missing', 'lost', 'taken'));

-- Down:
-- ALTER TABLE team_sso_domains DROP COLUMN owed_warning;
