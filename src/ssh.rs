use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use russh::client::{self, AuthResult, Handle, Handler};
use russh::keys::{load_secret_key, HashAlg, PrivateKeyWithHashAlg};
use russh::{ChannelMsg, ChannelWriteHalf};
use tokio::sync::{mpsc, oneshot, Mutex};

use crate::db::VaultDb;
use crate::models::{AuthType, ServerConnectConfig};

#[derive(Debug, Clone)]
pub struct HostKeyPrompt {
    pub host: String,
    pub port: u16,
    pub stored_fingerprint: String,
    pub received_fingerprint: String,
}

pub type PromptHostKeyFn =
    Arc<dyn Fn(HostKeyPrompt, oneshot::Sender<bool>) + Send + Sync>;

pub struct ClientHandler {
    pub host: String,
    pub port: u16,
    pub db: VaultDb,
    pub prompt_host_key: PromptHostKeyFn,
}

fn format_fingerprint(pk: &russh::keys::PublicKeyOrCertificate) -> String {
    match pk {
        russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => {
            key.fingerprint(HashAlg::Sha256).to_string()
        }
        russh::keys::PublicKeyOrCertificate::Certificate(cert) => {
            cert.public_key().fingerprint(HashAlg::Sha256).to_string()
        }
    }
}

impl Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fp = format_fingerprint(server_public_key);
        let existing = self
            .db
            .get_host_fingerprint(&self.host, self.port)
            .map_err(|_| russh::Error::UnknownKey)?;

        match existing {
            None => {
                // TOFU: first time seeing this host — store and trust
                let _ = self
                    .db
                    .upsert_host_fingerprint(&self.host, self.port, &fp);
                Ok(true)
            }
            Some(stored) if stored == fp => Ok(true),
            Some(stored) => {
                let (tx, rx) = oneshot::channel();
                (self.prompt_host_key)(
                    HostKeyPrompt {
                        host: self.host.clone(),
                        port: self.port,
                        stored_fingerprint: stored,
                        received_fingerprint: fp.clone(),
                    },
                    tx,
                );
                let trusted = rx.await.unwrap_or(false);
                if trusted {
                    let _ = self
                        .db
                        .upsert_host_fingerprint(&self.host, self.port, &fp);
                }
                Ok(trusted)
            }
        }
    }
}

pub async fn connect_ssh_handle(
    config: &ServerConnectConfig,
    db: VaultDb,
    prompt_host_key: PromptHostKeyFn,
) -> Result<Handle<ClientHandler>, String> {
    let russh_config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(3600)),
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        ..Default::default()
    });

    let handler = ClientHandler {
        host: config.host.clone(),
        port: config.port,
        db,
        prompt_host_key,
    };

    let addr = format!("{}:{}", config.host, config.port);
    let mut handle = tokio::time::timeout(
        Duration::from_secs(20),
        client::connect(russh_config, addr.as_str(), handler),
    )
    .await
    .map_err(|_| format!("Connection timed out connecting to {addr}"))?
    .map_err(|e| format!("SSH connection failed: {e}"))?;

    let auth_res = match config.auth_type {
        AuthType::Password => handle
            .authenticate_password(&config.username, &config.secret)
            .await
            .map_err(|e| format!("Password authentication error: {e}"))?,
        AuthType::Key => {
            let key_path = Path::new(&config.secret);
            let key_pair = load_secret_key(key_path, None)
                .map_err(|e| format!("Failed to load private key '{}': {e}", config.secret))?;

            let rsa_hash = if key_pair.algorithm().is_rsa() {
                handle
                    .best_supported_rsa_hash()
                    .await
                    .ok()
                    .flatten()
                    .flatten()
            } else {
                None
            };

            let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key_pair), rsa_hash);
            handle
                .authenticate_publickey(&config.username, key_with_alg)
                .await
                .map_err(|e| format!("Public key authentication error: {e}"))?
        }
    };

    match auth_res {
        AuthResult::Success => Ok(handle),
        AuthResult::Failure { .. } => {
            Err("Authentication rejected by server (check username/password or key)".to_string())
        }
    }
}

pub enum SshEvent {
    Data { server_id: String, bytes: Vec<u8> },
    Connected { server_id: String },
    Error { server_id: String, message: String },
    Closed { server_id: String },
}

enum SessionCmd {
    Write(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

#[derive(Clone)]
pub struct SshManager {
    db: VaultDb,
    sessions: Arc<Mutex<HashMap<String, mpsc::UnboundedSender<SessionCmd>>>>,
    prompt_host_key: PromptHostKeyFn,
}

impl SshManager {
    pub fn new(db: VaultDb, prompt_host_key: PromptHostKeyFn) -> Self {
        Self {
            db,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            prompt_host_key,
        }
    }

    pub async fn connect(
        &self,
        server_id: String,
        cols: u32,
        rows: u32,
        event_tx: mpsc::UnboundedSender<SshEvent>,
    ) {
        // Avoid duplicate connections if already active
        {
            let guard = self.sessions.lock().await;
            if guard.contains_key(&server_id) {
                return;
            }
        }

        let config = match self.db.load_server_config(&server_id) {
            Ok(c) => c,
            Err(e) => {
                let _ = event_tx.send(SshEvent::Error {
                    server_id,
                    message: e,
                });
                return;
            }
        };

        let handle = match connect_ssh_handle(&config, self.db.clone(), self.prompt_host_key.clone()).await {
            Ok(h) => h,
            Err(e) => {
                let _ = event_tx.send(SshEvent::Error {
                    server_id,
                    message: e,
                });
                return;
            }
        };

        let channel = match handle.channel_open_session().await {
            Ok(c) => c,
            Err(e) => {
                let _ = event_tx.send(SshEvent::Error {
                    server_id,
                    message: format!("Failed to open SSH channel: {e}"),
                });
                return;
            }
        };

        if let Err(e) = channel
            .request_pty(true, "xterm-256color", cols.max(20), rows.max(5), 0, 0, &[])
            .await
        {
            let _ = event_tx.send(SshEvent::Error {
                server_id,
                message: format!("PTY request failed: {e}"),
            });
            return;
        }

        if let Err(e) = channel.request_shell(true).await {
            let _ = event_tx.send(SshEvent::Error {
                server_id,
                message: format!("Shell request failed: {e}"),
            });
            return;
        }

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SessionCmd>();
        {
            let mut guard = self.sessions.lock().await;
            guard.insert(server_id.clone(), cmd_tx);
        }

        let _ = event_tx.send(SshEvent::Connected {
            server_id: server_id.clone(),
        });

        let (mut read_half, write_half) = channel.split();
        let write_half: Arc<Mutex<ChannelWriteHalf<russh::client::Msg>>> =
            Arc::new(Mutex::new(write_half));
        let sessions = self.sessions.clone();
        let sid = server_id.clone();

        tokio::spawn(async move {
            let mut writer_closed = false;
            loop {
                tokio::select! {
                    Some(cmd) = cmd_rx.recv(), if !writer_closed => {
                        match cmd {
                            SessionCmd::Write(bytes) => {
                                let w = write_half.lock().await;
                                if w.data(&bytes[..]).await.is_err() {
                                    writer_closed = true;
                                }
                            }
                            SessionCmd::Resize { cols, rows } => {
                                let w = write_half.lock().await;
                                let _ = w.window_change(cols.max(20), rows.max(5), 0, 0).await;
                            }
                            SessionCmd::Close => {
                                let w = write_half.lock().await;
                                let _ = w.eof().await;
                                let _ = w.close().await;
                                break;
                            }
                        }
                    }
                    msg = read_half.wait() => {
                        match msg {
                            Some(ChannelMsg::Data { data }) => {
                                let _ = event_tx.send(SshEvent::Data {
                                    server_id: sid.clone(),
                                    bytes: data.to_vec(),
                                });
                            }
                            Some(ChannelMsg::ExtendedData { data, .. }) => {
                                let _ = event_tx.send(SshEvent::Data {
                                    server_id: sid.clone(),
                                    bytes: data.to_vec(),
                                });
                            }
                            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                                break;
                            }
                            _ => {}
                        }
                    }
                }
            }

            {
                let mut guard = sessions.lock().await;
                guard.remove(&sid);
            }
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
            let _ = event_tx.send(SshEvent::Closed { server_id: sid });
        });
    }

    pub async fn write(&self, server_id: &str, bytes: Vec<u8>) {
        let guard = self.sessions.lock().await;
        if let Some(tx) = guard.get(server_id) {
            let _ = tx.send(SessionCmd::Write(bytes));
        }
    }

    pub async fn resize(&self, server_id: &str, cols: u32, rows: u32) {
        let guard = self.sessions.lock().await;
        if let Some(tx) = guard.get(server_id) {
            let _ = tx.send(SessionCmd::Resize { cols, rows });
        }
    }

    pub async fn disconnect(&self, server_id: &str) {
        let tx = {
            let mut guard = self.sessions.lock().await;
            guard.remove(server_id)
        };
        if let Some(tx) = tx {
            let _ = tx.send(SessionCmd::Close);
        }
    }

    pub async fn disconnect_all(&self) {
        let txs: Vec<_> = {
            let mut guard = self.sessions.lock().await;
            guard.drain().map(|(_, tx)| tx).collect()
        };
        for tx in txs {
            let _ = tx.send(SessionCmd::Close);
        }
    }
}
