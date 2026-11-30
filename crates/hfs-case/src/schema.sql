-- Case database schema, version 3. Times are Unix seconds (UTC). FAT times (and exFAT times without a UTC offset) carry no zone: they are the device's local wall clock, kept raw in floating_times and converted to UTC with the evidence time zone.

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- One row per evidence image added to the case.
CREATE TABLE evidence (
    id            INTEGER PRIMARY KEY,
    label         TEXT    NOT NULL,
    path          TEXT    NOT NULL UNIQUE,
    format        TEXT    NOT NULL,
    size_bytes    INTEGER NOT NULL,
    stored_md5    TEXT,            -- hashes recorded inside the container at acquisition
    stored_sha1   TEXT,
    computed_md5  TEXT,            -- hashes computed here (case verify)
    computed_sha1 TEXT,
    hash_verified INTEGER,         -- NULL = not run, 1 = every stored hash matched, 0 = a mismatch
    verified_at   TEXT,
    info          TEXT,            -- container metadata, one "key: value" per line
    added_at      TEXT    NOT NULL,
    tz            TEXT    NOT NULL DEFAULT 'UTC'  -- IANA zone of the device and of the display; reads its floating (FAT) times
);

-- Partitions (or the whole disk) of an evidence image.
CREATE TABLE volumes (
    id          INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    idx         INTEGER NOT NULL,  -- partition index as shown by `hfs info`
    scheme      TEXT    NOT NULL,  -- MBR, GPT or none
    start_lba   INTEGER NOT NULL,
    sectors     INTEGER NOT NULL,
    kind        TEXT,              -- MBR type byte or GPT type GUID
    label       TEXT,
    fs          TEXT    NOT NULL,
    ingested_at TEXT,              -- when the file listing was loaded
    file_count  INTEGER,
    UNIQUE (evidence_id, idx)
);

-- Every file and folder found in a volume, including deleted ones.
CREATE TABLE files (
    id           INTEGER PRIMARY KEY,
    volume_id    INTEGER NOT NULL REFERENCES volumes(id) ON DELETE CASCADE,
    record       INTEGER NOT NULL, -- NTFS MFT record number, or a walk-order id on FAT
    seq          INTEGER NOT NULL, -- NTFS sequence number (0 on FAT)
    parent       INTEGER NOT NULL, -- record of the containing folder
    name         TEXT    NOT NULL,
    path         TEXT    NOT NULL,
    is_dir       INTEGER NOT NULL,
    deleted      INTEGER NOT NULL,
    size         INTEGER NOT NULL,
    created      INTEGER,
    modified     INTEGER,
    accessed     INTEGER,
    mft_modified INTEGER,
    UNIQUE (volume_id, record)
);
CREATE INDEX files_path ON files (volume_id, path COLLATE NOCASE);
CREATE INDEX files_name ON files (name COLLATE NOCASE);
CREATE INDEX files_parent ON files (volume_id, parent);

-- NTFS alternate data streams.
CREATE TABLE streams (
    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    name    TEXT    NOT NULL,
    size    INTEGER NOT NULL,
    PRIMARY KEY (file_id, name)
);

-- Hash and signature results; stream = '' is the file's main data.
CREATE TABLE hashes (
    file_id       INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    stream        TEXT    NOT NULL DEFAULT '',
    status        TEXT    NOT NULL,  -- Match, MISMATCH, NoExt, Unknown, Empty, AllZero, ERROR, Skipped
    sig_type      TEXT,
    expected_type TEXT,              -- type implied by the extension when it disagrees with sig_type
    md5           TEXT,
    sha1          TEXT,
    sha256        TEXT,
    entropy       REAL,
    error         TEXT,
    known         INTEGER,           -- 1 = in the loaded hash set, 0 = not, NULL = no set used / not hashed
    hashed_at     TEXT    NOT NULL,
    PRIMARY KEY (file_id, stream)
);
CREATE INDEX hashes_md5 ON hashes (md5);
CREATE INDEX hashes_sha256 ON hashes (sha256);
CREATE INDEX hashes_status ON hashes (status);

-- NTFS change journal records.
CREATE TABLE usn (
    volume_id     INTEGER NOT NULL REFERENCES volumes(id) ON DELETE CASCADE,
    usn           INTEGER NOT NULL,
    offset        INTEGER NOT NULL,  -- byte offset in $UsnJrnl:$J
    filetime      INTEGER NOT NULL,  -- raw Windows FILETIME
    time          INTEGER,           -- Unix seconds
    reason        INTEGER NOT NULL,  -- USN_REASON_* bit mask
    reasons       TEXT    NOT NULL,  -- flag names joined with |
    source_info   INTEGER NOT NULL,
    attributes    INTEGER NOT NULL,
    file_record   INTEGER NOT NULL,
    file_seq      INTEGER NOT NULL,
    parent_record INTEGER NOT NULL,
    parent_seq    INTEGER NOT NULL,
    name          TEXT    NOT NULL,
    parent_path   TEXT    NOT NULL,  -- may contain <#record> where a folder can no longer be named
    path_complete INTEGER NOT NULL,
    PRIMARY KEY (volume_id, offset)
);
CREATE INDEX usn_time ON usn (volume_id, time);
CREATE INDEX usn_file ON usn (volume_id, file_record);

CREATE TABLE bookmarks (
    id         INTEGER PRIMARY KEY,
    file_id    INTEGER REFERENCES files(id) ON DELETE SET NULL,
    folder     TEXT NOT NULL DEFAULT 'My Bookmarks',
    path       TEXT,                 -- kept even if the file row is later replaced
    comment    TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Entropy tests (does the data look encrypted?): one row per file, or per whole volume tested raw.
CREATE TABLE entropy_tests (
    id            INTEGER PRIMARY KEY,
    volume_id     INTEGER NOT NULL REFERENCES volumes(id) ON DELETE CASCADE,
    file_id       INTEGER REFERENCES files(id) ON DELETE CASCADE,   -- NULL: the whole volume, tested raw
    bytes         INTEGER NOT NULL,   -- bytes examined
    total_bytes   INTEGER NOT NULL,   -- size of the file or volume (larger than `bytes` when a volume was sampled)
    entropy       REAL    NOT NULL,   -- bits per byte
    chi_p         REAL    NOT NULL,   -- chi-square p-value against uniform bytes (random data: anywhere in 0..1)
    serial        REAL    NOT NULL,   -- serial correlation (random data: about 0)
    pi_error      REAL,               -- Monte Carlo pi error in percent
    blocks        INTEGER NOT NULL,   -- whole 64 KiB blocks examined
    random_blocks INTEGER NOT NULL,   -- of which random-looking
    verdict       TEXT    NOT NULL,   -- encrypted | not-uniform | known-format | structured | blank | too-small
    confidence    TEXT    NOT NULL,   -- low | medium | high: how much data the verdict rests on
    format        TEXT,               -- recognised file format, if any
    profile       TEXT,               -- up to 64 comma-separated block entropies, in order
    notes         TEXT,
    tested_at     TEXT    NOT NULL
);
CREATE UNIQUE INDEX entropy_file ON entropy_tests (file_id) WHERE file_id IS NOT NULL;
CREATE UNIQUE INDEX entropy_volume ON entropy_tests (volume_id) WHERE file_id IS NULL;
CREATE INDEX entropy_verdict ON entropy_tests (verdict);

-- Audit trail of what was done to the case.
CREATE TABLE log (
    id     INTEGER PRIMARY KEY,
    at     TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT,
    chain  TEXT              -- SHA-256 over the previous row's chain and this row; see Case::verify_log
);

-- The raw local wall-clock times (as if UTC) of entries whose times are floating, one column per time; a NULL
-- column is a time that was not floating (or absent). files.created/modified/accessed hold the converted instants.
CREATE TABLE floating_times (
    file_id  INTEGER PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
    created  INTEGER,
    modified INTEGER,
    accessed INTEGER
);

-- Files found by carving unallocated space (or a whole volume) from their content.
CREATE TABLE carved (
    id        INTEGER PRIMARY KEY,
    volume_id INTEGER NOT NULL REFERENCES volumes(id) ON DELETE CASCADE,
    offset    INTEGER NOT NULL,   -- from the volume's first byte
    length    INTEGER NOT NULL,
    ext       TEXT    NOT NULL,
    kind      TEXT    NOT NULL,   -- the format that recognised it
    md5       TEXT    NOT NULL,
    sha1      TEXT    NOT NULL,
    sha256    TEXT    NOT NULL,
    entropy   REAL    NOT NULL,
    known     INTEGER,            -- 1 = in the loaded hash set, 0 = not, NULL = no set used
    carved_at TEXT    NOT NULL,
    UNIQUE (volume_id, offset)
);
CREATE INDEX carved_md5 ON carved (md5);
CREATE INDEX carved_sha256 ON carved (sha256);

-- @@v6 (everything after this line is also the 5 -> 6 migration)
-- Hash sets matched against this case (the sets themselves live in the hash set library, not here).
CREATE TABLE hashsets (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    kind        TEXT    NOT NULL,   -- good | bad | notable
    hashes      INTEGER NOT NULL,   -- number of hashes in the set when it was matched
    file_sha256 TEXT    NOT NULL,   -- SHA-256 of the set file, so the exact list can be identified later
    source      TEXT,
    matched_at  TEXT    NOT NULL
);

-- Files (and streams) whose MD5, SHA-1 or SHA-256 is in a set.
CREATE TABLE hash_hits (
    set_id  INTEGER NOT NULL REFERENCES hashsets(id) ON DELETE CASCADE,
    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    stream  TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (file_id, stream, set_id)
);
CREATE INDEX hash_hits_set ON hash_hits (set_id);

CREATE TABLE carved_hits (
    set_id    INTEGER NOT NULL REFERENCES hashsets(id) ON DELETE CASCADE,
    carved_id INTEGER NOT NULL REFERENCES carved(id) ON DELETE CASCADE,
    PRIMARY KEY (carved_id, set_id)
);

-- Matches with the file's place and the set's name, for browsing and SQL.
CREATE VIEW hash_hit_files AS
    SELECT s.name AS hash_set, s.kind AS kind, e.label AS evidence, v.idx AS partition, f.path AS path, h.stream AS stream,
           f.size AS size, f.deleted AS deleted, x.md5 AS md5, x.sha1 AS sha1, x.sha256 AS sha256, f.id AS file_id
    FROM hash_hits h
    JOIN hashsets s ON s.id = h.set_id
    JOIN files f ON f.id = h.file_id
    JOIN volumes v ON v.id = f.volume_id
    JOIN evidence e ON e.id = v.evidence_id
    LEFT JOIN hashes x ON x.file_id = h.file_id AND x.stream = h.stream;

-- @@v7 (everything from this line to the end is also the 6 -> 7 migration)
-- Keyword searches run against this case, and every hit.
CREATE TABLE keyword_searches (
    id         INTEGER PRIMARY KEY,
    name       TEXT    NOT NULL,
    terms      TEXT    NOT NULL,   -- one keyword or expression per line
    options    TEXT    NOT NULL,   -- regex, case, whole word, encodings
    scope      TEXT    NOT NULL,   -- which volumes and folder
    created_at TEXT    NOT NULL,
    files      INTEGER NOT NULL DEFAULT 0,   -- files and streams searched
    bytes      INTEGER NOT NULL DEFAULT 0,
    hits       INTEGER NOT NULL DEFAULT 0,
    seconds    REAL,
    notes      TEXT                -- limits reached, files that could not be read
);

CREATE TABLE keyword_hits (
    id        INTEGER PRIMARY KEY,
    search_id INTEGER NOT NULL REFERENCES keyword_searches(id) ON DELETE CASCADE,
    file_id   INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    stream    TEXT    NOT NULL DEFAULT '',
    part      TEXT    NOT NULL DEFAULT '',   -- the entry of a ZIP-based document, '' for the file's own bytes
    term      TEXT    NOT NULL,
    encoding  TEXT    NOT NULL,              -- ascii | utf16le | utf16be
    offset    INTEGER NOT NULL,              -- of the match in the file (or in the text of the part)
    length    INTEGER NOT NULL,              -- bytes
    before    TEXT,
    matched   TEXT    NOT NULL,
    after     TEXT
);
CREATE INDEX keyword_hits_search ON keyword_hits (search_id, term);
CREATE INDEX keyword_hits_file ON keyword_hits (file_id);

CREATE VIEW keyword_hit_files AS
    SELECT k.search_id AS search_id, s.name AS search, k.term AS term, e.label AS evidence, v.idx AS partition, f.path AS path, k.stream AS stream, k.part AS part,
           k.encoding AS encoding, k.offset AS offset, k.before || k.matched || k.after AS context, f.deleted AS deleted, f.id AS file_id
    FROM keyword_hits k
    JOIN keyword_searches s ON s.id = k.search_id
    JOIN files f ON f.id = k.file_id
    JOIN volumes v ON v.id = f.volume_id
    JOIN evidence e ON e.id = v.evidence_id;

-- @@v8 (everything from this line to the end is also the 7 -> 8 migration)
-- Metadata read from inside files (photo EXIF and GPS, Office and PDF properties, program headers, media tags).
CREATE TABLE file_metadata (
    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    grp     TEXT    NOT NULL,   -- Camera, Date, GPS, Image, Document, Program, ...
    key     TEXT    NOT NULL,
    value   TEXT    NOT NULL
);
CREATE INDEX file_metadata_file ON file_metadata (file_id);
CREATE INDEX file_metadata_key ON file_metadata (key, value);

-- When metadata was extracted for each volume, and how much was found.
CREATE TABLE metadata_runs (
    volume_id  INTEGER PRIMARY KEY REFERENCES volumes(id) ON DELETE CASCADE,
    ran_at     TEXT    NOT NULL,
    files_read INTEGER NOT NULL,
    files_with INTEGER NOT NULL,
    items      INTEGER NOT NULL
);

CREATE VIEW file_metadata_files AS
    SELECT e.label AS evidence, v.idx AS partition, f.path AS path, m.grp AS grp, m.key AS key, m.value AS value, f.id AS file_id, f.deleted AS deleted
    FROM file_metadata m
    JOIN files f ON f.id = m.file_id
    JOIN volumes v ON v.id = f.volume_id
    JOIN evidence e ON e.id = v.evidence_id;

-- @@v9 (everything from this line to the end is also the 8 -> 9 migration)
-- Windows artifacts read from registry hives (system, programs, autoruns, USB, networks, program execution, accounts).
CREATE TABLE artifacts (
    id        INTEGER PRIMARY KEY,
    volume_id INTEGER NOT NULL REFERENCES volumes(id) ON DELETE CASCADE,
    category  TEXT    NOT NULL,
    name      TEXT    NOT NULL,
    detail    TEXT,
    time      INTEGER,            -- Unix seconds (UTC); a floating (zone-less) time was converted with the evidence zone
    floating  INTEGER NOT NULL DEFAULT 0,
    time_note TEXT,               -- what the time is: last connected, last execution, key last written, ...
    user      TEXT,
    source    TEXT                -- hive and key the row came from
);
CREATE INDEX artifacts_volume ON artifacts (volume_id, category);
CREATE INDEX artifacts_time ON artifacts (time);

-- When artifacts were read for each volume, from which hives, and what had to be noted about them.
CREATE TABLE artifact_runs (
    volume_id INTEGER PRIMARY KEY REFERENCES volumes(id) ON DELETE CASCADE,
    ran_at    TEXT    NOT NULL,
    hives     INTEGER NOT NULL,
    rows      INTEGER NOT NULL,
    notes     TEXT
);

CREATE VIEW artifact_rows AS
    SELECT e.label AS evidence, v.idx AS partition, a.category AS category, a.name AS name, a.detail AS detail,
           hfs_local_time(a.time, e.tz) AS time, a.time_note AS time_note, a.user AS user, a.source AS source, a.volume_id AS volume_id
    FROM artifacts a JOIN volumes v ON v.id = a.volume_id JOIN evidence e ON e.id = v.evidence_id;

-- @@v10 (everything from this line to the next @@ marker is also the 9 -> 10 migration)
-- Windows event logs (.evtx) read from the volumes: one row per log file and per event.
CREATE TABLE event_logs (
    id         INTEGER PRIMARY KEY,
    volume_id  INTEGER NOT NULL REFERENCES volumes(id) ON DELETE CASCADE,
    path       TEXT    NOT NULL,
    name       TEXT    NOT NULL,
    size       INTEGER NOT NULL,
    events     INTEGER NOT NULL,
    problems   INTEGER NOT NULL,
    notes      TEXT,                 -- damaged chunks, a dirty log, records that could not be decoded
    first_time INTEGER,
    last_time  INTEGER,
    deleted    INTEGER NOT NULL DEFAULT 0,
    read_at    TEXT    NOT NULL,
    UNIQUE (volume_id, path)
);

CREATE TABLE events (
    id         INTEGER PRIMARY KEY,
    log_id     INTEGER NOT NULL REFERENCES event_logs(id) ON DELETE CASCADE,
    record_id  INTEGER NOT NULL,     -- the record number inside the log
    filetime   INTEGER NOT NULL,     -- TimeCreated as FILETIME ticks (100 ns since 1601); the record header's time if the event has none
    time       INTEGER,              -- the same as Unix seconds (UTC)
    event_id   INTEGER NOT NULL,
    level      INTEGER,
    provider   TEXT    NOT NULL,
    channel    TEXT,
    computer   TEXT,
    user_sid   TEXT,
    summary    TEXT,                 -- one line in plain language (see hfs_analyze::evtx_summary)
    data       TEXT                  -- name=value pairs of EventData / UserData, each value cut at 4,000 characters
);
CREATE INDEX events_time ON events (time);
CREATE INDEX events_id ON events (event_id, provider);
CREATE INDEX events_log ON events (log_id, record_id);

-- The event's XML as Windows would show it, zlib-compressed.
CREATE TABLE event_xml (
    event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
    xml      BLOB NOT NULL
);

CREATE VIEW event_rows AS
    SELECT ev.label AS evidence, v.idx AS partition, l.name AS log, e.record_id AS record_id, hfs_local_time(e.time, ev.tz) AS time,
           e.event_id AS event_id, e.level AS level, e.provider AS provider, e.channel AS channel, e.computer AS computer,
           e.user_sid AS user_sid, e.summary AS summary, e.data AS data, e.id AS event_pk, l.volume_id AS volume_id
    FROM events e JOIN event_logs l ON l.id = e.log_id JOIN volumes v ON v.id = l.volume_id JOIN evidence ev ON ev.id = v.evidence_id;

-- @@v11 (everything from this line to the next @@ marker is also the 10 -> 11 migration)
-- The picture kept with an artifact row (the largest thumbnail of a thumbnail-cache identifier), shown in the Artifacts tab.
CREATE TABLE artifact_images (
    artifact_id INTEGER PRIMARY KEY REFERENCES artifacts(id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL,   -- bmp | jpg | png | gif
    width       INTEGER NOT NULL,
    height      INTEGER NOT NULL,
    data        BLOB    NOT NULL
);

-- The same view as before with the row's id added at the end (the Artifacts tab uses it to fetch the picture).
DROP VIEW artifact_rows;
CREATE VIEW artifact_rows AS
    SELECT e.label AS evidence, v.idx AS partition, a.category AS category, a.name AS name, a.detail AS detail,
           hfs_local_time(a.time, e.tz) AS time, a.time_note AS time_note, a.user AS user, a.source AS source, a.volume_id AS volume_id,
           a.id AS artifact_pk
    FROM artifacts a JOIN volumes v ON v.id = a.volume_id JOIN evidence e ON e.id = v.evidence_id;

-- @@v12 (everything from this line to the end is also the 11 -> 12 migration)
-- A bookmarked timeline row (a file time, a change-journal record, an artifact or an event): the bookmark itself is a
-- row of `bookmarks`; this is what the row said when it was bookmarked, so the bookmark stays meaningful when the
-- artifacts or events are read again later. For a file time `bookmarks.file_id` is also set.
CREATE TABLE bookmark_items (
    bookmark_id INTEGER PRIMARY KEY REFERENCES bookmarks(id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL,   -- file | journal | artifact | event | email | carved | keyword | import
    volume_id   INTEGER REFERENCES volumes(id) ON DELETE SET NULL,
    ref_id      INTEGER,            -- id of the row it came from at that time (files.id, usn rowid, artifacts.id, events.id)
    time        INTEGER NOT NULL,   -- the row's time, Unix seconds (UTC)
    category    TEXT    NOT NULL,   -- timeline category: File system, Program execution, ...
    source      TEXT    NOT NULL,   -- time type (Created, Modified, ...), artifact category, or event provider and id
    name        TEXT    NOT NULL,   -- path, artifact name or event summary
    detail      TEXT
);
CREATE INDEX bookmark_items_time ON bookmark_items (time);

-- @@v13 (everything from this line to the end is also the 12 -> 13 migration)
-- Artifacts and events can be bookmarked from their own tabs, and some of them have no time (an installed program, a
-- local account): the time of a bookmarked item is now optional.
DROP INDEX bookmark_items_time;
ALTER TABLE bookmark_items RENAME TO bookmark_items_v12;
CREATE TABLE bookmark_items (
    bookmark_id INTEGER PRIMARY KEY REFERENCES bookmarks(id) ON DELETE CASCADE,
    kind        TEXT    NOT NULL,   -- file | journal | artifact | event | email | carved | keyword | import
    volume_id   INTEGER REFERENCES volumes(id) ON DELETE SET NULL,
    ref_id      INTEGER,            -- id of the row it came from at that time (files.id, usn rowid, artifacts.id, events.id)
    time        INTEGER,            -- the row's time, Unix seconds (UTC); empty for a row that has none
    category    TEXT    NOT NULL,   -- timeline category: File system, Program execution, ...
    source      TEXT    NOT NULL,   -- time type (Created, Modified, ...), artifact category, or event provider and id
    name        TEXT    NOT NULL,   -- path, artifact name or event summary
    detail      TEXT
);
INSERT INTO bookmark_items (bookmark_id, kind, volume_id, ref_id, time, category, source, name, detail)
    SELECT bookmark_id, kind, volume_id, ref_id, time, category, source, name, detail FROM bookmark_items_v12;
DROP TABLE bookmark_items_v12;
CREATE INDEX bookmark_items_time ON bookmark_items (time);

-- @@v14 (everything from this line to the end is also the 13 -> 14 migration)
-- Email read from the volumes' mail files (.eml, mbox, Thunderbird folders). The whole message is kept compressed in
-- message_raw so the viewer can show every header, the HTML and the attachments.
CREATE TABLE mail_sources (
    id        INTEGER PRIMARY KEY,
    volume_id INTEGER NOT NULL REFERENCES volumes(id) ON DELETE CASCADE,
    path      TEXT    NOT NULL,
    kind      TEXT    NOT NULL,   -- eml | mbox
    size      INTEGER NOT NULL,
    deleted   INTEGER NOT NULL DEFAULT 0,
    messages  INTEGER NOT NULL DEFAULT 0,
    notes     TEXT,
    read_at   TEXT    NOT NULL
);
CREATE TABLE messages (
    id            INTEGER PRIMARY KEY,
    source_id     INTEGER NOT NULL REFERENCES mail_sources(id) ON DELETE CASCADE,
    n             INTEGER NOT NULL,   -- position in the mail file, from 1
    subject       TEXT,
    sender        TEXT,
    recipients    TEXT,
    cc            TEXT,
    date          INTEGER,            -- the Date header, Unix seconds (UTC)
    envelope_date INTEGER,            -- the date on the mbox From line, Unix seconds (UTC)
    message_id    TEXT,
    in_reply_to   TEXT,
    labels        TEXT,
    size          INTEGER NOT NULL,
    attachments   INTEGER NOT NULL DEFAULT 0,
    hops          INTEGER NOT NULL DEFAULT 0,
    body          TEXT,               -- plain text of the body (the text of the HTML when there is no plain part)
    notes         TEXT
);
CREATE INDEX messages_source ON messages (source_id);
CREATE INDEX messages_date ON messages (date);
CREATE TABLE message_raw (
    message_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    raw        BLOB NOT NULL          -- zlib
);
CREATE TABLE message_attachments (
    id           INTEGER PRIMARY KEY,
    message_id   INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    name         TEXT,
    content_type TEXT,
    size         INTEGER NOT NULL,
    sha256       TEXT
);
CREATE INDEX message_attachments_message ON message_attachments (message_id);
CREATE VIEW mail_rows AS
    SELECT m.id AS message_pk, ev.label AS evidence, v.idx AS partition, s.path AS source, s.deleted AS deleted, m.n AS n,
           m.subject AS subject, m.sender AS sender, m.recipients AS recipients, m.cc AS cc, hfs_local_time(m.date, ev.tz) AS date,
           m.date AS utime, m.labels AS labels, m.attachments AS attachments, m.size AS size, m.message_id AS message_id,
           s.volume_id AS volume_id
    FROM messages m JOIN mail_sources s ON s.id = m.source_id JOIN volumes v ON v.id = s.volume_id JOIN evidence ev ON ev.id = v.evidence_id;

-- @@v15 (everything from this line to the end is also the 14 -> 15 migration)
-- Flags and details of bookmarks: a flag (Follow up, Interesting, ...) with its colour, and what part of the item matters
-- (the selected text or bytes of a file, a picture's metadata, a keyword hit with its context).
CREATE TABLE bookmark_details (
    bookmark_id INTEGER PRIMARY KEY REFERENCES bookmarks(id) ON DELETE CASCADE,
    flag        TEXT    NOT NULL DEFAULT '',   -- '' or a flag name (see flags.rs)
    what        TEXT    NOT NULL DEFAULT '',   -- selection | metadata | keyword | '' (the whole item)
    excerpt     TEXT,                          -- the selected text, hex, metadata or hit context
    offset      INTEGER,                       -- where a selection starts (bytes or characters, see the comment)
    length      INTEGER
);
CREATE INDEX bookmark_details_flag ON bookmark_details (flag);

-- @@v16 (everything from this line to the end is also the 15 -> 16 migration)
-- Soft removal of an evidence item: nothing is deleted; the item is left out of views until restored.
ALTER TABLE evidence ADD COLUMN removed_at TEXT;
ALTER TABLE evidence ADD COLUMN removed_reason TEXT;
ALTER TABLE evidence ADD COLUMN removed_by TEXT;

-- @@v17 (everything from this line to the end is also the 16 -> 17 migration)
-- Antivirus (ClamAV) verdicts per file; stream = '' is the file's main data. A "Clean" verdict is not proof of safety.
CREATE TABLE av_results (
    file_id    INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    stream     TEXT    NOT NULL DEFAULT '',
    verdict    TEXT    NOT NULL,   -- Clean, Infected, Error, Skipped
    signature  TEXT,               -- the signature name when Infected
    detail     TEXT,               -- why a file was Skipped or could not be scanned
    scanned_at TEXT    NOT NULL,
    engine     TEXT    NOT NULL,   -- clamd's version line: engine, signature database number and date
    PRIMARY KEY (file_id, stream)
);
CREATE INDEX av_results_verdict ON av_results (verdict);

-- When each volume was last scanned, and what was found.
CREATE TABLE av_runs (
    volume_id     INTEGER PRIMARY KEY REFERENCES volumes(id) ON DELETE CASCADE,
    ran_at        TEXT    NOT NULL,
    files_scanned INTEGER NOT NULL,
    infected      INTEGER NOT NULL,
    errors        INTEGER NOT NULL,
    skipped       INTEGER NOT NULL,
    engine        TEXT    NOT NULL
);

CREATE VIEW av_findings AS
    SELECT e.label AS evidence, v.idx AS partition, f.path AS path, a.signature AS signature, a.scanned_at AS scanned_at, a.engine AS engine,
           f.id AS file_id, f.volume_id AS volume_id, f.deleted AS deleted
    FROM av_results a
    JOIN files f ON f.id = a.file_id
    JOIN volumes v ON v.id = f.volume_id
    JOIN evidence e ON e.id = v.evidence_id
    WHERE a.verdict = 'Infected';

-- @@v18 (everything from this line to the end is also the 17 -> 18 migration)
-- Timeline additions: tool CSVs imported as timeline rows, and the examiner's saved timeline filters.
-- (IF NOT EXISTS so that older-case tests that only drop some tables can still migrate.)
CREATE TABLE IF NOT EXISTS timeline_imports (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL,   -- shown as the Source of its rows and in the import list
    source_path TEXT,               -- the CSV it was read from
    tool        TEXT,               -- the tool that wrote it, when known
    time_column TEXT    NOT NULL,   -- the CSV column the time came from
    zone        TEXT    NOT NULL,   -- how zone-less times were read: UTC or +hh:mm
    imported_at TEXT    NOT NULL,
    rows        INTEGER NOT NULL DEFAULT 0,
    skipped     INTEGER NOT NULL DEFAULT 0,   -- CSV rows with no readable time
    notes       TEXT
);
CREATE TABLE IF NOT EXISTS timeline_import_rows (
    id        INTEGER PRIMARY KEY,
    import_id INTEGER NOT NULL REFERENCES timeline_imports(id) ON DELETE CASCADE,
    time      INTEGER NOT NULL,     -- Unix seconds (UTC)
    source    TEXT    NOT NULL,
    name      TEXT    NOT NULL,
    detail    TEXT
);
CREATE INDEX IF NOT EXISTS timeline_import_rows_time ON timeline_import_rows (time);
CREATE INDEX IF NOT EXISTS timeline_import_rows_import ON timeline_import_rows (import_id);
CREATE TABLE IF NOT EXISTS timeline_filters (
    id       INTEGER PRIMARY KEY,
    name     TEXT NOT NULL UNIQUE,
    settings TEXT NOT NULL,         -- the filter as JSON (written and read by the Timeline tab)
    saved_at TEXT NOT NULL
);

-- @@v19 (everything from this line to the end is also the 18 -> 19 migration)
-- Case notes: every saved version of the examiner's notes, with the SHA-256 of its text (the "hash of record" is
-- the newest row). The notes also live in a text file next to the case file; opening the notes compares that file
-- with the newest row here.
CREATE TABLE IF NOT EXISTS case_notes (
    id       INTEGER PRIMARY KEY,
    saved_at TEXT    NOT NULL,
    sha256   TEXT    NOT NULL,
    bytes    INTEGER NOT NULL,
    content  TEXT    NOT NULL
);

-- @@v20 (everything from this line to the end is also the 19 -> 20 migration)
-- What the Zone.Identifier stream ("Mark of the Web") of a file says: the security zone it came from
-- (3 = Internet) and, when the browser recorded them, the page it was downloaded from and the file's URL.
CREATE TABLE IF NOT EXISTS zone_ids (
    file_id  INTEGER PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
    zone     INTEGER,
    referrer TEXT,
    host_url TEXT,
    raw      TEXT NOT NULL
);

-- Where an item in the Recycle Bin was deleted from, read from its $I file. `file_id` is the $R file (the data).
CREATE TABLE IF NOT EXISTS recycle_origin (
    file_id    INTEGER PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE,
    i_file_id  INTEGER,
    orig_path  TEXT    NOT NULL,   -- as recorded, e.g. C:\Users\a\Downloads\x.zip
    orig_dir   TEXT    NOT NULL,   -- folder in this volume's path form, e.g. Users/a/Downloads
    orig_name  TEXT    NOT NULL,
    deleted_at INTEGER,            -- Unix seconds (UTC)
    orig_size  INTEGER
);
CREATE INDEX IF NOT EXISTS recycle_origin_dir ON recycle_origin (orig_dir COLLATE NOCASE);
