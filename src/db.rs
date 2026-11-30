use std::sync::mpsc::{channel, Sender};
use rusqlite::{params, Connection};
use tracing::error;

pub struct QueryRecord{
    pub ts: i64,
    pub client_ip: String,
    pub domain: String,
    pub qtype: u16,
    pub rcode: Option<u8>,
    pub latency_ms: Option<u32>,
    pub action: String,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS queries (
    id         INTEGER PRIMARY KEY,
    ts         INTEGER NOT NULL,
    client_ip  TEXT    NOT NULL,
    domain     TEXT    NOT NULL,
    qtype      INTEGER NOT NULL,
    rcode      INTEGER,
    latency_ms INTEGER,
    action     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_queries_ts     ON queries(ts);
CREATE INDEX IF NOT EXISTS idx_queries_domain ON queries(domain);
"#;

pub fn init_db(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SCHEMA)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    Ok(())
}

pub fn insert_batch(conn: &mut Connection, batch: &[QueryRecord]) -> rusqlite::Result<()>{
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare_cached("INSERT INTO queries (ts, client_ip, domain, qtype, rcode, latency_ms, action) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?;
        for r in batch { stmt.execute(params![r.ts, r.client_ip, r.domain, r.qtype, r.rcode, r.latency_ms, r.action])?; }
    }
    tx.commit()?;

    Ok(())
}

pub fn spawn_writer(path: &str) -> anyhow::Result<Sender<QueryRecord>>{
    let mut conn = Connection::open(path)?;
    init_db(&conn)?;

    let (tx, rx) = channel::<QueryRecord>();

    std::thread::spawn(move || {
        loop {
            let first = match rx.recv(){
                Ok(r) => r,
                Err(_) => break,
            };

            let mut batch = vec![first];

            while batch.len() < 100 {
                match rx.try_recv(){
                    Ok(r) => batch.push(r),
                    Err(_) => break,
                }
            }

            if let Err(e) = insert_batch(&mut conn, &batch){
                error!(error = %e, "db write failed");
            }
        }
    });

    Ok(tx)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inserts_and_reads_back() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_db(&conn).unwrap();

        let batch = vec![
            QueryRecord { ts: 1000, client_ip: "127.0.0.1".into(), domain: "example.com".into(), qtype: 1, rcode: Some(0), latency_ms: Some(100), action: "forward".into() },
            QueryRecord { ts: 1001, client_ip: "127.0.0.1".into(), domain: "example.com".into(), qtype: 28, rcode: Some(0), latency_ms: Some(150), action: "forward".into() },
        ];
        insert_batch(&mut conn, &batch).unwrap();

        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM queries WHERE domain = ?1", params!["example.com"], |row| row.get(0))
            .unwrap();
        assert_eq!(n, 2);
    }
}
