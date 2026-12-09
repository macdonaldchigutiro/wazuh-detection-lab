"""Database schema for optional read-only Wazuh Indexer cursor."""
def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS wazuh_collector_checkpoint (
        source_key TEXT PRIMARY KEY,
        watermark TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        last_received INTEGER NOT NULL DEFAULT 0,
        last_imported INTEGER NOT NULL DEFAULT 0
    )""")
