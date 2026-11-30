mod dns;
mod db;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tracing::{error, info, warn};
use dns::parse_query;
use db::QueryRecord;
use crate::dns::Query;

#[tokio::main]
async fn main() -> anyhow::Result<()>{
    tracing_subscriber::fmt().init();
    let socket = UdpSocket::bind("127.0.0.1:53").await?;
    let socket = Arc::new(socket);
    let db_tx = db::spawn_writer("dns.db")?;
    let mut buf = [0u8; 4096];

    loop {
        let (len, src) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => { warn!(error = %e, "recv error"); continue; }
        };

        let packet = &buf[..len];

        let query = match parse_query(packet) {
            Some(q) => q,
            None => {
                warn!(client = %src, bytes = len, "bad packet");
                continue;
            }
        };

        let domain = query.question.name.clone();
        let arc_socket = Arc::clone(&socket);
        let db_tx = db_tx.clone();
        let packet = packet.to_vec();

        tokio::spawn(async move {
            match handle_query(arc_socket, db_tx, packet, src, query).await{
                Ok(_) => {},
                Err(e) => {
                    warn!(client = %src, error = %e, domain=%domain, "handle query failed");
                }
            }
        });
    }
}

async fn forward(packet: &[u8], upstream: &str) -> anyhow::Result<Vec<u8>>{
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.send_to(packet, upstream).await?;
    let mut buf = [0u8; 4096];
    let (len, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await??;
    if len < 12 || packet.len() < 2|| buf[..2] != packet[..2]{
        anyhow::bail!("upstream response too short or ID mismatch");
    }
    Ok(buf[..len].to_vec())
}

async fn handle_query(
    socket: Arc<UdpSocket>,
    db_tx: Sender<QueryRecord>,
    packet: Vec<u8>,
    src: SocketAddr,
    query: Query
) -> anyhow::Result<()> {
    info!(client = %src, domain = %query.question.name, qtype = query.question.qtype, "query received");

    let record = QueryRecord {
        ts: SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as i64,
        client_ip: src.ip().to_string(),
        domain: query.question.name.to_lowercase(),
        qtype: query.question.qtype,
    };

    if let Err(e) = db_tx.send(record) {
        error!(error = %e, "db writer is gone");
    }

    match forward(&packet, "1.1.1.1:53").await {
        Ok(reply) => {
            if let Err(e) = socket.send_to(&reply, src).await {
                warn!(client = %src, error = %e, domain = %query.question.name, "send reply failed");
            }
        },
        Err(e) => warn!(client = %src, error = %e, domain = %query.question.name, "forward failed"),
    };

    Ok(())
}
