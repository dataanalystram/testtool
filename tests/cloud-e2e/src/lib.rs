//! Test-support for the cloud end-to-end suite: a loopback TCP fault-injection proxy
//! (Toxiproxy-style "cut the connection") used to simulate broker outages between an adapter and
//! an emulator. Loopback only; used by `tests/` and nothing else.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};

/// Forwards `127.0.0.1:<port>` to an upstream loopback address. While cut, new connections are
/// accepted and immediately closed and established ones are torn down at their next read.
#[derive(Debug, Clone)]
pub struct FaultProxy {
    pub addr: SocketAddr,
    cut: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
}

impl FaultProxy {
    pub async fn start(upstream: SocketAddr) -> std::io::Result<Self> {
        assert!(upstream.ip().is_loopback(), "fault proxy only fronts loopback emulators");
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let cut = Arc::new(AtomicBool::new(false));
        let generation = Arc::new(AtomicU64::new(0));
        let (c, g) = (cut.clone(), generation.clone());
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                if c.load(Ordering::SeqCst) {
                    drop(inbound);
                    continue;
                }
                let (c2, g2) = (c.clone(), g.clone());
                let my_gen = g2.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(mut outbound) = TcpStream::connect(upstream).await else { return };
                    let watch = async {
                        loop {
                            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                            if c2.load(Ordering::SeqCst) || g2.load(Ordering::SeqCst) != my_gen {
                                return;
                            }
                        }
                    };
                    tokio::select! {
                        _ = copy_bidirectional(&mut inbound, &mut outbound) => {}
                        () = watch => {}
                    }
                });
            }
        });
        Ok(Self { addr, cut, generation })
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Simulate an outage: drop live connections and refuse new ones.
    pub fn cut(&self) {
        self.cut.store(true, Ordering::SeqCst);
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    pub fn restore(&self) {
        self.cut.store(false, Ordering::SeqCst);
    }
}
