-- Schema 2 (3.4.1): attempts for one queued target. Applied by database.mjs in one transaction, to a new
-- database as well. Never edit a released migration.
--
-- A row of schedule_result stays the logical target: one per run and host, with the states it had. What is
-- new is why it waits and which attempts it had. Existing rows keep retry_protocol 0 (the job ID is the run
-- ID and "busy" ends the job), also those that wait or run now. No old result is queued again.

ALTER TABLE schedule_result ADD COLUMN retry_protocol INTEGER NOT NULL DEFAULT 0 CHECK (retry_protocol IN (0,1));
ALTER TABLE schedule_result ADD COLUMN active_attempt_id TEXT;
ALTER TABLE schedule_result ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0;
-- started is the latest claim. The first one counts for the delay between hosts.
ALTER TABLE schedule_result ADD COLUMN first_claimed INTEGER;
ALTER TABLE schedule_result ADD COLUMN first_busy_at INTEGER;
ALTER TABLE schedule_result ADD COLUMN last_busy_at INTEGER;
ALTER TABLE schedule_result ADD COLUMN last_busy_code TEXT;
ALTER TABLE schedule_result ADD COLUMN next_eligible_at INTEGER;
-- Exceptions that applied to an earlier attempt: a later attempt never installs more than the first could.
ALTER TABLE schedule_result ADD COLUMN excluded TEXT NOT NULL DEFAULT '[]';

-- 1: the versions were chosen in the order. 0: found at the first attempt of an order that names packages only.
ALTER TABLE ops_expected ADD COLUMN ordered INTEGER NOT NULL DEFAULT 0 CHECK (ordered IN (0,1));

-- What the agent of a channel said about attempts in its last contact.
ALTER TABLE schedule_runner ADD COLUMN job_attempts INTEGER;

CREATE TABLE schedule_attempt (
  attempt_id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  host TEXT NOT NULL,
  channel TEXT NOT NULL,
  sequence INTEGER NOT NULL CHECK (sequence BETWEEN 1 AND 6),
  status TEXT NOT NULL CHECK (status IN ('offered','claimed','finished')),
  offered_at INTEGER NOT NULL,
  claimed_at INTEGER,
  finished_at INTEGER,
  -- SHA-256 of the reservation. The value itself is only in the offer. The lease is reservation_expires of the target.
  reservation BLOB NOT NULL,
  -- busy = nothing was started and the target waits; otherwise the state in which the target ended.
  outcome TEXT,
  code TEXT,
  report_hash BLOB,
  late_report TEXT,
  UNIQUE (run_id, host, sequence),
  FOREIGN KEY (run_id, host) REFERENCES schedule_result(run_id, host)
);
CREATE UNIQUE INDEX schedule_attempt_open ON schedule_attempt(run_id, host) WHERE status <> 'finished';
CREATE INDEX schedule_attempt_channel ON schedule_attempt(host, channel, finished_at);
CREATE INDEX schedule_retry ON schedule_result(first_busy_at) WHERE state = 'waiting' AND first_busy_at IS NOT NULL;

-- Whatever ends a target also ends its attempt: cancellation, a closed window, a lost agent, a restored
-- backup, an operator release. After that no reservation can be claimed and a late report is only evidence.
CREATE TRIGGER schedule_target_ended AFTER UPDATE OF state ON schedule_result
WHEN NEW.state NOT IN ('waiting','running') AND NEW.active_attempt_id IS NOT NULL
BEGIN
  UPDATE schedule_attempt SET status = 'finished', finished_at = COALESCE(NEW.finished, offered_at), outcome = NEW.state
  WHERE attempt_id = NEW.active_attempt_id AND status <> 'finished';
END;
