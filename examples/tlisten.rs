//! Test helper only (not part of the shipped tool): bind TCP ports so the
//! port-detection check has something to find inside minimal test containers.
//! Usage: tlisten 12345 2222 ...  (binds each, then sleeps forever)

use std::net::TcpListener;

fn main() {
    let ports: Vec<u16> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    let ports = if ports.is_empty() { vec![12345u16] } else { ports };
    let mut held = Vec::new();
    for p in ports {
        match TcpListener::bind(("0.0.0.0", p)) {
            Ok(l) => {
                println!("listening on {}", p);
                held.push(l);
            }
            Err(e) => eprintln!("bind {} failed: {}", p, e),
        }
    }
    // Keep the sockets open.
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}
