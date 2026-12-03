use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};

use crate::config::SignalServerConfig;
use crate::error::Result;
use crate::platform::set_tcp_low_latency;
use crate::protocol::{read_json_line, send_json_line, verify_token, AckMsg, WireMsg};

struct AgentHandle {
    conn_id: u64,
    tx: mpsc::Sender<WireMsg>,
}

#[derive(Default)]
struct SignalState {
    agents: HashMap<String, AgentHandle>,
    pending: HashMap<String, oneshot::Sender<TcpStream>>,
}

/// Signaling and fallback relay server.
pub struct SignalServer {
    listener: TcpListener,
    local_port: u16,
    auth_token: String,
    state: Arc<Mutex<SignalState>>,
    next_conn_id: Arc<AtomicU64>,
}

impl SignalServer {
    /// Bind the signaling TCP listener on `listen_host:listen_port`.
    pub async fn bind(listen_host: &str, listen_port: u16, auth_token: String) -> Result<Self> {
        let addr = if listen_host.contains(':') && !listen_host.starts_with('[') {
            format!("[{listen_host}]:{listen_port}")
        } else {
            format!("{listen_host}:{listen_port}")
        };
        let listener = TcpListener::bind(&addr).await?;
        let local_port = listener.local_addr()?.port();
        eprintln!("[signal] listening on {addr} (actual port {local_port})");
        Ok(Self {
            listener,
            local_port,
            auth_token,
            state: Arc::new(Mutex::new(SignalState::default())),
            next_conn_id: Arc::new(AtomicU64::new(1)),
        })
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Accept incoming signaling/relay connections until `shutdown` receives `true` or is closed.
    pub async fn serve_until(&self, mut shutdown: watch::Receiver<bool>) -> Result<()> {
        loop {
            tokio::select! {
                res = self.listener.accept() => {
                    let (stream, _peer_addr) = res?;
                    set_tcp_low_latency(&stream, 16384);
                    let state = Arc::clone(&self.state);
                    let expected_token = self.auth_token.clone();
                    let next_id = Arc::clone(&self.next_conn_id);
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, expected_token, state, next_id).await;
                    });
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// Run signaling server until Ctrl-C / SIGTERM.
    pub async fn serve_forever(cfg: SignalServerConfig) -> Result<()> {
        let server = Self::bind(&cfg.listen_host, cfg.listen_port, cfg.auth_token).await?;
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = tx.send(true);
        });
        server.serve_until(rx).await
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    expected_token: String,
    state: Arc<Mutex<SignalState>>,
    next_id: Arc<AtomicU64>,
) -> Result<()> {
    let first_msg = tokio::time::timeout(
        Duration::from_secs(10),
        read_json_line::<_, WireMsg>(&mut stream),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "initial read timeout"))??;

    let Some(msg) = first_msg else {
        return Ok(());
    };

    let provided_token = match &msg {
        WireMsg::Register { token, .. }
        | WireMsg::Dial { token, .. }
        | WireMsg::RelayAccept { token, .. } => token.as_str(),
        _ => {
            let _ = send_json_line(&mut stream, &AckMsg::err("unknown_op")).await;
            return Ok(());
        }
    };

    if !verify_token(provided_token, &expected_token) {
        let _ = send_json_line(&mut stream, &AckMsg::err("unauthorized")).await;
        return Ok(());
    }

    match msg {
        WireMsg::Register { peer, .. } => {
            handle_register(stream, peer, state, next_id).await?;
        }
        WireMsg::Dial {
            peer,
            target_port,
            callback_ip,
            callback_port,
            session_id,
            ..
        } => {
            handle_dial(
                stream,
                peer,
                target_port,
                callback_ip,
                callback_port,
                session_id,
                state,
            )
            .await?;
        }
        WireMsg::RelayAccept { session_id, .. } => {
            handle_relay_accept(stream, session_id, state).await?;
        }
        _ => {}
    }

    Ok(())
}

async fn handle_register(
    mut stream: TcpStream,
    peer: String,
    state: Arc<Mutex<SignalState>>,
    next_id: Arc<AtomicU64>,
) -> Result<()> {
    let peer = peer.trim().to_string();
    if peer.is_empty() {
        let _ = send_json_line(&mut stream, &AckMsg::err("missing_peer")).await;
        return Ok(());
    }

    send_json_line(&mut stream, &AckMsg::ok()).await?;

    let conn_id = next_id.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::channel::<WireMsg>(64);
    {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.agents.insert(
            peer.clone(),
            AgentHandle {
                conn_id,
                tx: tx.clone(),
            },
        );
    }
    eprintln!("[signal] registered peer={peer}");

    let (mut rd, mut wr) = stream.into_split();

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if send_json_line(&mut wr, &msg).await.is_err() {
                break;
            }
        }
    });

    loop {
        match tokio::time::timeout(
            Duration::from_secs(60),
            read_json_line::<_, WireMsg>(&mut rd),
        )
        .await
        {
            Ok(Ok(Some(WireMsg::Ping))) => {
                if tx.send(WireMsg::Pong).await.is_err() {
                    break;
                }
            }
            Ok(Ok(Some(_))) => {}
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => break,
        }
    }

    writer_task.abort();
    {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cur) = guard.agents.get(&peer) {
            if cur.conn_id == conn_id {
                guard.agents.remove(&peer);
            }
        }
    }
    eprintln!("[signal] disconnected peer={peer}");
    Ok(())
}

async fn handle_dial(
    mut client_stream: TcpStream,
    peer: String,
    target_port: u16,
    callback_ip: String,
    callback_port: u16,
    session_id: String,
    state: Arc<Mutex<SignalState>>,
) -> Result<()> {
    let peer = peer.trim().to_string();
    let session_id = session_id.trim().to_string();

    let maybe_dial = {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match (
            guard.agents.get(&peer).map(|h| h.tx.clone()),
            session_id.is_empty(),
        ) {
            (Some(tx), false) => {
                let (otx, orx) = oneshot::channel();
                guard.pending.insert(session_id.clone(), otx);
                Some((tx, orx))
            }
            _ => None,
        }
    };

    let Some((agent_tx, rx_relay)) = maybe_dial else {
        let _ = send_json_line(&mut client_stream, &AckMsg::err("peer_offline")).await;
        return Ok(());
    };

    let incoming = WireMsg::Incoming {
        session_id: session_id.clone(),
        target_port,
        callback_ip,
        callback_port,
    };

    if agent_tx.send(incoming).await.is_err() {
        {
            let mut guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.pending.remove(&session_id);
        }
        let _ = send_json_line(&mut client_stream, &AckMsg::err("agent_write_failed")).await;
        return Ok(());
    }

    let deadline = tokio::time::sleep(Duration::from_secs(4));
    tokio::pin!(deadline);
    tokio::pin!(rx_relay);

    let mut agent_relay: Option<TcpStream> = None;
    loop {
        tokio::select! {
            res = &mut rx_relay => {
                if let Ok(sock) = res {
                    agent_relay = Some(sock);
                }
                break;
            }
            peek_res = async {
                let mut peek_buf = [0u8; 1];
                client_stream.peek(&mut peek_buf).await
            } => {
                match peek_res {
                    Ok(0) | Err(_) => break, // Client closed or errored after direct P2P succeeded.
                    Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
            () = &mut deadline => {
                break;
            }
        }
    }

    {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.pending.remove(&session_id);
    }

    if let Some(mut agent_sock) = agent_relay {
        let short = session_id.get(..8).unwrap_or(&session_id);
        eprintln!("[signal] relay session={short} peer={peer} port={target_port}");
        send_json_line(&mut client_stream, &AckMsg::ok_mode("relay")).await?;
        send_json_line(&mut agent_sock, &AckMsg::ok()).await?;
        let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut agent_sock).await;
    }

    Ok(())
}

async fn handle_relay_accept(
    mut agent_sock: TcpStream,
    session_id: String,
    state: Arc<Mutex<SignalState>>,
) -> Result<()> {
    let session_id = session_id.trim().to_string();
    let tx = {
        let mut guard = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.pending.remove(&session_id)
    };

    match tx {
        Some(sender) => {
            if let Err(mut rejected_sock) = sender.send(agent_sock) {
                let _ = send_json_line(&mut rejected_sock, &AckMsg::err("session_expired")).await;
            }
        }
        None => {
            let _ = send_json_line(&mut agent_sock, &AckMsg::err("session_expired")).await;
        }
    }

    Ok(())
}
