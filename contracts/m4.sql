BEGIN IMMEDIATE;
UPDATE contribution SET proto=coalesce((SELECT protocol FROM frame WHERE frame.dataset=contribution.dataset AND frame.obs=contribution.obs),'Unknown') WHERE source='capture' AND proto='Unknown';
CREATE TABLE rollup AS SELECT * FROM contribution WHERE 0;
CREATE UNIQUE INDEX rollup_key ON rollup(dataset,obs);
CREATE INDEX rollup_time ON rollup(dataset,end_ns);
CREATE VIEW traffic AS SELECT * FROM contribution UNION ALL SELECT * FROM rollup;
CREATE TABLE retention(dataset TEXT PRIMARY KEY,detail_until INTEGER,resolution INTEGER,expired_until INTEGER);
PRAGMA user_version=4;
COMMIT;
