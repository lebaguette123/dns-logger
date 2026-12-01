mod blocklist;
mod db;
mod dns;

use crate::blocklist::is_blocked;
use crate::dns::{Query, build_nxdomain, parse_header};
use db::QueryRecord;
use dns::parse_query;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use anyhow::Context;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tracing::{error, info, warn};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().init();
    let socket = UdpSocket::bind("127.0.0.1:53").await?;
    let socket = Arc::new(socket);

    let blocklist = blocklist::load("blocklist.txt").context("loading blocklist.txt")?;
    info!(count = blocklist.len(), "blocklist loaded");
    let blocklist = Arc::new(blocklist);

    let db_tx = db::spawn_writer("dns.db")?;
    let mut buf = [0u8; 4096];

    loop {
        let (len, src) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "recv error");
                continue;
            }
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
        let blocklist = Arc::clone(&blocklist);

        tokio::spawn(async move {
            if let Err(e) = handle_query(arc_socket, db_tx, packet, src, query, blocklist).await {
                warn!(client = %src, error = %e, domain=%domain, "handle query failed");
            }
        });
    }
}

async fn forward(packet: &[u8], upstream: &str) -> anyhow::Result<Vec<u8>> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.send_to(packet, upstream).await?;
    let mut buf = [0u8; 4096];
    let (len, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await??;
    if len < 12 || packet.len() < 2 || buf[..2] != packet[..2] {
        anyhow::bail!("upstream response too short or ID mismatch");
    }
    Ok(buf[..len].to_vec())
}

async fn handle_query(
    socket: Arc<UdpSocket>,
    db_tx: Sender<QueryRecord>,
    packet: Vec<u8>,
    src: SocketAddr,
    query: Query,
    blocklist: Arc<HashSet<String>>,
) -> anyhow::Result<()> {
    info!(client = %src, domain = %query.question.name, qtype = query.question.qtype, "query received");
    let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as i64;
    let domain = query.question.name.to_lowercase();
    if is_blocked(&domain, &blocklist) {
        let reply = build_nxdomain(&packet, query.question_end)
            .ok_or_else(|| anyhow::anyhow!("failed to build NXDOMAIN reply for {}", domain))?;

        if let Err(e) = socket.send_to(&reply, src).await {
            warn!(client = %src, error = %e, domain = %domain, "send reply failed");
        }

        let record = QueryRecord {
            ts,
            client_ip: src.ip().to_string(),
            domain,
            qtype: query.question.qtype,
            rcode: Some(3),
            latency_ms: None,
            action: "blocked".into(),
        };

        if let Err(e) = db_tx.send(record) {
            error!(error = %e, "db writer is gone");
        }

        return Ok(());
    }
    let timer = Instant::now();

    let forward_result = forward(&packet, "1.1.1.1:53").await;
    let elapsed_ms = timer.elapsed().as_millis() as u32;

    let (rcode, action, latency_ms) = match forward_result {
        Ok(reply) => {
            if let Err(e) = socket.send_to(&reply, src).await {
                warn!(client = %src, error = %e, domain = %domain, "send reply failed");
            }
            let rcode = parse_header(&reply).map(|h| h.flags.rcode);
            let latency_ms = Some(elapsed_ms);
            let action = "forwarded".to_string();
            (rcode, action, latency_ms)
        }
        Err(e) => {
            warn!(client = %src, error = %e, domain = %domain, "forward failed");
            (None, "failed".to_string(), None)
        }
    };

    let record = QueryRecord {
        ts,
        client_ip: src.ip().to_string(),
        domain,
        qtype: query.question.qtype,
        rcode,
        latency_ms,
        action,
    };

    if let Err(e) = db_tx.send(record) {
        error!(error = %e, "db writer is gone");
    }

    Ok(())
}
