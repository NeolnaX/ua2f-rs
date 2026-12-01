//! Isolated-VM UDP/NFQUEUE and TCP-exemption probe. No external crates required.
//! Build: rustc --target x86_64-unknown-linux-musl -O udp_integrity_probe.rs -o /tmp/udp-probe
//! Run inside separate LAN/WAN namespaces, never against a production endpoint.
use std::env;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().collect();
    assert!(
        args.len() >= 3,
        "server BIND | client DEST LENGTH ok|drop | tcp-server BIND | tcp-client DEST"
    );
    let addr: SocketAddr = args[2].parse().unwrap();
    if args[1] == "tcp-server" {
        let listener = TcpListener::bind(addr).unwrap();
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut marker = [0; 8];
            stream.read_exact(&mut marker).unwrap();
            stream.write_all(&marker).unwrap();
        }
        return;
    }
    if args[1] == "tcp-client" {
        assert_eq!(args.len(), 3);
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.write_all(b"uarf-tcp").unwrap();
        let mut marker = [0; 8];
        stream.read_exact(&mut marker).unwrap();
        assert_eq!(&marker, b"uarf-tcp");
        println!("PASS {addr} TCP handshake and exact echo without core");
        return;
    }
    if args[1] == "server" {
        let sock = UdpSocket::bind(addr).unwrap();
        let mut buf = vec![0; 65536];
        loop {
            let (len, peer) = sock.recv_from(&mut buf).unwrap();
            sock.send_to(&buf[..len], peer).unwrap();
        }
    }
    assert_eq!(args.len(), 5);
    assert_eq!(args[1], "client");
    let len: usize = args[3].parse().unwrap();
    assert!((1..=65527).contains(&len));
    assert!(args[4] == "ok" || args[4] == "drop");
    let sock = UdpSocket::bind(if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sock.connect(addr).unwrap();
    let payload: Vec<u8> = (0..len).map(|i| ((i * 131 + 17) % 251) as u8).collect();
    assert_eq!(sock.send(&payload).unwrap(), len);
    let mut response = vec![0; 65536];
    match sock.recv(&mut response) {
        Ok(n) => {
            assert_eq!(args[4], "ok", "expected fail-closed drop, got {n} bytes");
            assert_eq!(n, len, "datagram truncated");
            assert_eq!(&response[..n], &payload, "datagram contents changed");
            println!("PASS {addr} payload={len} exact echo");
        }
        Err(err) => {
            assert_eq!(args[4], "drop", "unexpected receive failure: {err}");
            assert!(matches!(
                err.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ));
            println!("PASS {addr} payload={len} fail-closed drop");
        }
    }
}
