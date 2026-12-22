-- Reference initial migration for an empty local SQLite database.
PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
CREATE TABLE dataset(id TEXT PRIMARY KEY NOT NULL, local_cidrs_json TEXT NOT NULL, authority TEXT NOT NULL, basis TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 0);
CREATE TABLE receipt(
 dataset TEXT NOT NULL REFERENCES dataset(id), source TEXT NOT NULL, epoch TEXT NOT NULL, obs TEXT NOT NULL,
 digest TEXT NOT NULL, start_ns INTEGER NOT NULL, end_ns INTEGER NOT NULL, clock_uncertain INTEGER NOT NULL CHECK(clock_uncertain IN(0,1)), disposition TEXT NOT NULL CHECK(disposition IN ('accepted','provisional','baseline','quarantined')),
 PRIMARY KEY(dataset,source,epoch,obs)
) WITHOUT ROWID;
CREATE INDEX receipt_coverage ON receipt(dataset,end_ns);
CREATE TABLE series(
 dataset TEXT NOT NULL REFERENCES dataset(id), series_key TEXT NOT NULL,
 last_ns INTEGER NOT NULL, bytes_decimal TEXT NOT NULL, packets_decimal TEXT NOT NULL,
 closed INTEGER NOT NULL CHECK(closed IN(0,1)), PRIMARY KEY(dataset,series_key)
) WITHOUT ROWID;
CREATE TABLE contribution(
 dataset TEXT NOT NULL, source TEXT NOT NULL, epoch TEXT NOT NULL, obs TEXT NOT NULL,
 scope TEXT NOT NULL, end_ns INTEGER NOT NULL, local_addr TEXT NOT NULL, peer TEXT NOT NULL,
 direction TEXT NOT NULL CHECK(direction IN ('upload','download','internal','unknown')),
 basis TEXT NOT NULL, bytes_decimal TEXT NOT NULL, packets_decimal TEXT NOT NULL,
 PRIMARY KEY(dataset,source,epoch,obs),
 FOREIGN KEY(dataset,source,epoch,obs) REFERENCES receipt(dataset,source,epoch,obs)
) WITHOUT ROWID;
CREATE INDEX contribution_lookup ON contribution(dataset,scope,end_ns);
CREATE INDEX contribution_window ON contribution(dataset,end_ns);
CREATE TABLE checkpoint(dataset TEXT NOT NULL REFERENCES dataset(id), file_digest TEXT NOT NULL,
 next_line INTEGER NOT NULL CHECK(next_line>=1), next_offset INTEGER NOT NULL CHECK(next_offset>=0), PRIMARY KEY(dataset,file_digest)) WITHOUT ROWID;
PRAGMA user_version=1;
COMMIT;
