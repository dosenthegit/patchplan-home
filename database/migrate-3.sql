-- Schema 3 (3.4.1): what the user has approved, for every schedule and every run of it. Applied by database.mjs in
-- one transaction, to a new database as well. Never edit a released migration.
--
--   latest  the named packages to the newest version that the host allows when the job starts
--   exact   the named packages in the versions that were chosen, or that the host offers when the run first reaches it
--   all     whatever the host offers
--   none    restarts and scans
--
-- Everything that exists keeps what it was approved for. Named packages stay "exact", also in a schedule from 3.4.0:
-- only a person can choose "latest", in a new order or by editing a schedule. The default is the narrowest meaning, so
-- a row that somebody forgets to mark never installs more.

ALTER TABLE schedule_plan ADD COLUMN intent TEXT NOT NULL DEFAULT 'exact' CHECK (intent IN ('latest','exact','all','none'));
ALTER TABLE schedule_run ADD COLUMN intent TEXT NOT NULL DEFAULT 'exact' CHECK (intent IN ('latest','exact','all','none'));

UPDATE schedule_plan SET intent = CASE WHEN action NOT IN ('linux','windows-update','winget') THEN 'none' WHEN json_array_length(packages) = 0 THEN 'all' ELSE 'exact' END;
UPDATE schedule_run SET intent = CASE WHEN action NOT IN ('linux','windows-update','winget') THEN 'none' WHEN json_array_length(packages) = 0 THEN 'all' ELSE 'exact' END;
