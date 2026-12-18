-- Rebuild the FTS5 index with Porter stemming for better English term matching.
-- Preserve existing search_text rows and their rowids (rowid maps to documents.rowid).
CREATE TABLE IF NOT EXISTS fts_rebuild_backup (
    rowid      INTEGER PRIMARY KEY,
    search_text TEXT NOT NULL
);
DELETE FROM fts_rebuild_backup;
INSERT INTO fts_rebuild_backup(rowid, search_text)
SELECT rowid, search_text FROM fts;
DROP TABLE fts;
CREATE VIRTUAL TABLE fts USING fts5(
    search_text,
    tokenize = 'porter unicode61 remove_diacritics 2'
);
INSERT INTO fts(rowid, search_text)
SELECT rowid, search_text FROM fts_rebuild_backup;
DROP TABLE fts_rebuild_backup;
