//! Test helper only (not part of the shipped tool): open TCP connections to
//! many ports on a host and hold them open, so the monitor's port-scan
//! heuristic has a live socket table (one remote -> many local ports) to read.
//! Usage: tconnect <host> <port> [port...]

use std::net::TcpStream;
use std::time::Duration;

fn main() {
    let mut a = std::env::args().skip(1);
    let host = a.next().unwrap_or_else(|| "127.0.0.1".to_string());
    let ports: Vec<u16> = a.filter_map(|p| p.parse().ok()).collect();
    let mut held = Vec::new();
    for p in ports {
        match TcpStream::connect((host.as_str(), p)) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                held.push(s);
            }
            Err(e) => eprintln!("connect {} failed: {}", p, e),
        }
    }
    eprintln!("holding {} connections", held.len());
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
