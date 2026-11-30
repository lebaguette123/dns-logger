mod dns;
mod db;

use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use dns::parse_query;
use db::QueryRecord;

#[tokio::main]
async fn main() -> anyhow::Result<()>{
    let socket = UdpSocket::bind("127.0.0.1:53").await?;
    let db_tx = db::spawn_writer("dns.db")?;
    let mut buf = [0u8; 4096];

    loop {
        let (len, src) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => { println!("recv error: {}", e); continue; }
        };

        let packet = &buf[..len];

        let query = match parse_query(packet) {
            Some(q) => q,
            None => {
                println!("{} sent a bad packet ({} bytes)", src, len);
                continue;
            }
        };

        println!("{} asked for {} (type {})", src, query.question.name, query.question.qtype);

        let record = QueryRecord {
            ts: SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as i64,
            client_ip: src.ip().to_string(),
            domain: query.question.name.to_lowercase(),
            qtype: query.question.qtype,
        };

        if let Err(e) = db_tx.send(record) {
            println!("db writer is gone: {}", e);
        }

        match forward(packet, "1.1.1.1:53").await{
            Ok(reply) => {
                if let Err(e) = socket.send_to(&reply, src).await {
                    println!("send to {} failed: {}", src, e);
                }
            },
            Err(e) => println!("forward failed for {}: {}", src, e)
        };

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
