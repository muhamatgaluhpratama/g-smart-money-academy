CREATE TABLE IF NOT EXISTS auth_attempts (
  bucket_hash TEXT NOT NULL,
  attempted_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_bucket_time
  ON auth_attempts(bucket_hash, attempted_at);
CREATE INDEX IF NOT EXISTS idx_progress_user_completed
  ON progress(user_id, completed_at);
