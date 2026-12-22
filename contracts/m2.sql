BEGIN IMMEDIATE;
CREATE TABLE capture(
 dataset TEXT PRIMARY KEY REFERENCES dataset(id), path TEXT NOT NULL, digest TEXT NOT NULL,
 stats TEXT NOT NULL
);
CREATE TABLE frame(
 dataset TEXT NOT NULL, ordinal INTEGER NOT NULL, obs TEXT NOT NULL,
 device TEXT NOT NULL, conversation TEXT NOT NULL, protocol TEXT NOT NULL,
 offset_bytes INTEGER NOT NULL, captured INTEGER NOT NULL, original INTEGER NOT NULL,
 link INTEGER NOT NULL, interface INTEGER NOT NULL, digest BLOB NOT NULL,
 PRIMARY KEY(dataset,ordinal), UNIQUE(dataset,obs),
 FOREIGN KEY(dataset) REFERENCES dataset(id)
) WITHOUT ROWID;
CREATE INDEX frame_lookup ON frame(dataset,device,conversation,ordinal);
PRAGMA user_version=2;
COMMIT;
