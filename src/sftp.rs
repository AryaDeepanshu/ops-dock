use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh::client::Handle;
use russh_sftp::client::SftpSession;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::db::VaultDb;
use crate::models::{FileEntry, TransferProgress};
use crate::ssh::{connect_ssh_handle, ClientHandler, PromptHostKeyFn};

struct SftpConn {
    handle: Handle<ClientHandler>,
    sftp: Arc<SftpSession>,
}

#[derive(Clone)]
pub struct SftpManager {
    db: VaultDb,
    prompt_host_key: PromptHostKeyFn,
    sessions: Arc<Mutex<HashMap<String, SftpConn>>>,
    cancellations: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
}

#[derive(Debug, Clone)]
struct FileJob {
    from: String,
    to: String,
    bytes: u64,
}

impl SftpManager {
    pub fn new(db: VaultDb, prompt_host_key: PromptHostKeyFn) -> Self {
        Self {
            db,
            prompt_host_key,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            cancellations: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn connect(&self, server_id: &str) -> Result<String, String> {
        let sftp = self.open_session(server_id).await?;
        let home = sftp
            .canonicalize(".")
            .await
            .map_err(|e| format!("Failed to resolve remote home directory: {e}"))?;
        Ok(home)
    }

    pub async fn disconnect(&self, server_id: &str) {
        let conn = {
            let mut guard = self.sessions.lock().await;
            guard.remove(server_id)
        };
        if let Some(c) = conn {
            let _ = c.sftp.close().await;
            let _ = c
                .handle
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
        }
    }

    pub async fn disconnect_all(&self) {
        let conns: Vec<_> = {
            let mut guard = self.sessions.lock().await;
            guard.drain().map(|(_, c)| c).collect()
        };
        for c in conns {
            let _ = c.sftp.close().await;
            let _ = c
                .handle
                .disconnect(russh::Disconnect::ByApplication, "", "en")
                .await;
        }
    }

    async fn open_session(&self, server_id: &str) -> Result<Arc<SftpSession>, String> {
        {
            let guard = self.sessions.lock().await;
            if let Some(existing) = guard.get(server_id) {
                return Ok(existing.sftp.clone());
            }
        }

        let config = self.db.load_server_config(server_id)?;
        let handle =
            connect_ssh_handle(&config, self.db.clone(), self.prompt_host_key.clone()).await?;
        let channel = handle
            .channel_open_session()
            .await
            .map_err(|e| format!("Failed to open SFTP channel: {e}"))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| format!("Failed to start SFTP subsystem: {e}"))?;

        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| format!("SFTP initialization failed: {e}"))?;
        sftp.set_timeout(30);
        let sftp = Arc::new(sftp);

        let mut guard = self.sessions.lock().await;
        guard.insert(
            server_id.to_string(),
            SftpConn {
                handle,
                sftp: sftp.clone(),
            },
        );
        Ok(sftp)
    }

    pub async fn reconnect(&self, server_id: &str) -> Result<String, String> {
        self.disconnect(server_id).await;
        self.connect(server_id).await
    }

    pub async fn list_remote(&self, server_id: &str, remote_path: &str) -> Result<Vec<FileEntry>, String> {
        let sftp = self.open_session(server_id).await?;
        match Self::list_remote_with(&sftp, remote_path).await {
            Ok(entries) => Ok(entries),
            Err(first_err) if is_recoverable_sftp_error(&first_err) => {
                // Evict stale/closed cached SFTP sessions and retry once cleanly.
                self.disconnect(server_id).await;
                let fresh = self.open_session(server_id).await?;
                Self::list_remote_with(&fresh, remote_path).await
            }
            Err(err) => Err(err),
        }
    }

    async fn read_dir_resolved(sftp: &SftpSession, path: &str) -> Result<Vec<FileEntry>, String> {
        let read_dir = sftp
            .read_dir(path)
            .await
            .map_err(|e| format!("Failed to list '{path}': {e}"))?;

        let mut raw_entries: Vec<(FileEntry, bool)> = read_dir
            .filter(|e| {
                let name = e.file_name();
                name != "." && name != ".."
            })
            .map(|e| {
                let meta = e.metadata();
                // SFTP READDIR returns lstat attributes, so symlinks report FileMode::LNK
                // rather than FileMode::DIR; also handle servers that omit permissions.
                let needs_stat = meta.is_symlink() || meta.permissions.is_none();
                (
                    FileEntry {
                        name: e.file_name(),
                        is_dir: meta.is_dir(),
                        size: meta.size.unwrap_or(0),
                        mtime: meta.mtime.unwrap_or(0) as i64,
                    },
                    needs_stat,
                )
            })
            .collect();

        for (entry, needs_stat) in &mut raw_entries {
            if *needs_stat {
                let child_path = join_posix(path, &entry.name);
                if let Ok(target) = sftp.metadata(&child_path).await {
                    entry.is_dir = target.is_dir();
                    if let Some(size) = target.size {
                        entry.size = size;
                    }
                    if let Some(mtime) = target.mtime {
                        entry.mtime = mtime as i64;
                    }
                }
            }
        }

        Ok(raw_entries.into_iter().map(|(entry, _)| entry).collect())
    }

    async fn list_remote_with(sftp: &SftpSession, remote_path: &str) -> Result<Vec<FileEntry>, String> {
        let norm = normalize_posix_path(remote_path);
        let mut entries: Vec<FileEntry> = match Self::read_dir_resolved(sftp, &norm).await {
            Ok(list) if list.is_empty() && norm != "/" => {
                if let Ok(canon) = sftp.canonicalize(&norm).await {
                    let canon_norm = normalize_posix_path(&canon);
                    if canon_norm != norm {
                        Self::read_dir_resolved(sftp, &canon_norm).await.unwrap_or(list)
                    } else {
                        list
                    }
                } else {
                    list
                }
            }
            Ok(list) => list,
            Err(err) if norm != "/" => {
                if let Ok(canon) = sftp.canonicalize(&norm).await {
                    let canon_norm = normalize_posix_path(&canon);
                    if canon_norm != norm {
                        Self::read_dir_resolved(sftp, &canon_norm).await?
                    } else {
                        return Err(err);
                    }
                } else {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        };

        entries.sort_by(|a, b| match (a.is_dir, b.is_dir) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
        });
        Ok(entries)
    }

    pub async fn mkdir_remote(&self, server_id: &str, remote_path: &str) -> Result<(), String> {
        let sftp = self.open_session(server_id).await?;
        sftp.create_dir(remote_path)
            .await
            .map_err(|e| format!("mkdir failed: {e}"))
    }

    pub async fn rename_remote(
        &self,
        server_id: &str,
        old_path: &str,
        new_path: &str,
    ) -> Result<(), String> {
        let sftp = self.open_session(server_id).await?;
        sftp.rename(old_path, new_path)
            .await
            .map_err(|e| format!("Rename failed: {e}"))
    }

    pub async fn delete_remote(
        &self,
        server_id: &str,
        remote_path: &str,
        is_dir: bool,
    ) -> Result<(), String> {
        let sftp = self.open_session(server_id).await?;
        Self::remove_remote_recursive(&sftp, remote_path, is_dir).await
    }

    fn remove_remote_recursive<'a>(
        sftp: &'a SftpSession,
        remote_path: &'a str,
        is_dir: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if !is_dir {
                return sftp
                    .remove_file(remote_path)
                    .await
                    .map_err(|e| format!("Delete file failed: {e}"));
            }
            let entries = Self::list_remote_with(sftp, remote_path).await?;
            for entry in entries {
                let child = join_posix(remote_path, &entry.name);
                Self::remove_remote_recursive(sftp, &child, entry.is_dir).await?;
            }
            sftp.remove_dir(remote_path)
                .await
                .map_err(|e| format!("Delete folder failed: {e}"))
        })
    }

    pub async fn cancel_transfer(&self, transfer_id: &str) {
        let guard = self.cancellations.lock().await;
        if let Some(flag) = guard.get(transfer_id) {
            flag.store(true, Ordering::SeqCst);
        }
    }

    pub async fn upload_batch<F>(
        &self,
        server_id: &str,
        transfer_id: &str,
        items: Vec<(String, String)>,
        on_progress: F,
    ) -> Result<(usize, bool), String>
    where
        F: Fn(TransferProgress) + Send + Sync,
    {
        let sftp = self.open_session(server_id).await?;
        let cancel_flag = Arc::new(AtomicBool::new(false));
        {
            let mut guard = self.cancellations.lock().await;
            guard.insert(transfer_id.to_string(), cancel_flag.clone());
        }

        let res = async {
            let mut jobs = Vec::new();
            for (local_p, remote_p) in &items {
                if cancel_flag.load(Ordering::SeqCst) {
                    return Ok((0, true));
                }
                Self::plan_upload(&sftp, Path::new(local_p), remote_p, &mut jobs).await?;
            }

            let total_bytes: u64 = jobs.iter().map(|j| j.bytes).sum();
            let count = jobs.len();
            let mut bytes_done: u64 = 0;
            let mut last_emit = Instant::now() - Duration::from_secs(1);

            for (idx, job) in jobs.iter().enumerate() {
                if cancel_flag.load(Ordering::SeqCst) {
                    return Ok((idx, true));
                }
                let file_name = Path::new(&job.from)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| job.from.clone());

                on_progress(TransferProgress {
                    file_name: file_name.clone(),
                    file_transferred: 0,
                    file_bytes: job.bytes,
                    index: idx,
                    count,
                    bytes_done,
                    bytes_total: total_bytes,
                });

                let mut local_file = fs::File::open(&job.from)
                    .await
                    .map_err(|e| format!("Open local '{}' failed: {e}", job.from))?;
                let mut remote_file = sftp
                    .create(&job.to)
                    .await
                    .map_err(|e| format!("Create remote '{}' failed: {e}", job.to))?;

                let mut buf = vec![0u8; 64 * 1024];
                let mut file_transferred: u64 = 0;

                loop {
                    if cancel_flag.load(Ordering::SeqCst) {
                        let _ = remote_file.close().await;
                        let _ = self.db.log_transfer(
                            server_id,
                            "upload",
                            &job.from,
                            &job.to,
                            file_transferred,
                            "failed",
                        );
                        return Ok((idx, true));
                    }
                    let n = local_file
                        .read(&mut buf)
                        .await
                        .map_err(|e| format!("Read local '{}' failed: {e}", job.from))?;
                    if n == 0 {
                        break;
                    }
                    remote_file
                        .write_all(&buf[..n])
                        .await
                        .map_err(|e| format!("Write remote '{}' failed: {e}", job.to))?;
                    file_transferred += n as u64;
                    if last_emit.elapsed() >= Duration::from_millis(80) {
                        last_emit = Instant::now();
                        on_progress(TransferProgress {
                            file_name: file_name.clone(),
                            file_transferred,
                            file_bytes: job.bytes,
                            index: idx,
                            count,
                            bytes_done: bytes_done + file_transferred,
                            bytes_total: total_bytes,
                        });
                    }
                }
                remote_file
                    .close()
                    .await
                    .map_err(|e| format!("Close remote '{}' failed: {e}", job.to))?;
                bytes_done += job.bytes;
                let _ = self.db.log_transfer(
                    server_id,
                    "upload",
                    &job.from,
                    &job.to,
                    job.bytes,
                    "done",
                );
                on_progress(TransferProgress {
                    file_name,
                    file_transferred: job.bytes,
                    file_bytes: job.bytes,
                    index: idx,
                    count,
                    bytes_done,
                    bytes_total: total_bytes,
                });
            }

            Ok((count, false))
        }
        .await;

        let mut guard = self.cancellations.lock().await;
        guard.remove(transfer_id);
        res
    }

    pub async fn download_batch<F>(
        &self,
        server_id: &str,
        transfer_id: &str,
        items: Vec<(String, String)>,
        on_progress: F,
    ) -> Result<(usize, bool), String>
    where
        F: Fn(TransferProgress) + Send + Sync,
    {
        let sftp = self.open_session(server_id).await?;
        let cancel_flag = Arc::new(AtomicBool::new(false));
        {
            let mut guard = self.cancellations.lock().await;
            guard.insert(transfer_id.to_string(), cancel_flag.clone());
        }

        let res = async {
            let mut jobs = Vec::new();
            for (remote_p, local_p) in &items {
                if cancel_flag.load(Ordering::SeqCst) {
                    return Ok((0, true));
                }
                Self::plan_download(&sftp, remote_p, Path::new(local_p), &mut jobs).await?;
            }

            let total_bytes: u64 = jobs.iter().map(|j| j.bytes).sum();
            let count = jobs.len();
            let mut bytes_done: u64 = 0;
            let mut last_emit = Instant::now() - Duration::from_secs(1);

            for (idx, job) in jobs.iter().enumerate() {
                if cancel_flag.load(Ordering::SeqCst) {
                    return Ok((idx, true));
                }
                let file_name = Path::new(&job.from)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| job.from.clone());

                on_progress(TransferProgress {
                    file_name: file_name.clone(),
                    file_transferred: 0,
                    file_bytes: job.bytes,
                    index: idx,
                    count,
                    bytes_done,
                    bytes_total: total_bytes,
                });

                let mut remote_file = sftp
                    .open(&job.from)
                    .await
                    .map_err(|e| format!("Open remote '{}' failed: {e}", job.from))?;
                let mut local_file = fs::File::create(&job.to)
                    .await
                    .map_err(|e| format!("Create local '{}' failed: {e}", job.to))?;

                let mut buf = vec![0u8; 64 * 1024];
                let mut file_transferred: u64 = 0;

                loop {
                    if cancel_flag.load(Ordering::SeqCst) {
                        let _ = remote_file.close().await;
                        let _ = self.db.log_transfer(
                            server_id,
                            "download",
                            &job.to,
                            &job.from,
                            file_transferred,
                            "failed",
                        );
                        return Ok((idx, true));
                    }
                    let n = remote_file
                        .read(&mut buf)
                        .await
                        .map_err(|e| format!("Read remote '{}' failed: {e}", job.from))?;
                    if n == 0 {
                        break;
                    }
                    local_file
                        .write_all(&buf[..n])
                        .await
                        .map_err(|e| format!("Write local '{}' failed: {e}", job.to))?;
                    file_transferred += n as u64;
                    if last_emit.elapsed() >= Duration::from_millis(80) {
                        last_emit = Instant::now();
                        on_progress(TransferProgress {
                            file_name: file_name.clone(),
                            file_transferred,
                            file_bytes: job.bytes,
                            index: idx,
                            count,
                            bytes_done: bytes_done + file_transferred,
                            bytes_total: total_bytes,
                        });
                    }
                }
                let _ = local_file.flush().await;
                let _ = remote_file.close().await;
                bytes_done += job.bytes;
                let _ = self.db.log_transfer(
                    server_id,
                    "download",
                    &job.to,
                    &job.from,
                    job.bytes,
                    "done",
                );
                on_progress(TransferProgress {
                    file_name,
                    file_transferred: job.bytes,
                    file_bytes: job.bytes,
                    index: idx,
                    count,
                    bytes_done,
                    bytes_total: total_bytes,
                });
            }

            Ok((count, false))
        }
        .await;

        let mut guard = self.cancellations.lock().await;
        guard.remove(transfer_id);
        res
    }

    fn plan_upload<'a>(
        sftp: &'a SftpSession,
        local_path: &'a Path,
        remote_path: &'a str,
        jobs: &'a mut Vec<FileJob>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let meta = fs::metadata(local_path)
                .await
                .map_err(|e| format!("Stat local '{}' failed: {e}", local_path.display()))?;
            if !meta.is_dir() {
                jobs.push(FileJob {
                    from: local_path.to_string_lossy().to_string(),
                    to: remote_path.to_string(),
                    bytes: meta.len(),
                });
                return Ok(());
            }
            let _ = sftp.create_dir(remote_path).await;
            let mut dir = fs::read_dir(local_path)
                .await
                .map_err(|e| format!("Read local dir '{}' failed: {e}", local_path.display()))?;
            while let Some(entry) = dir
                .next_entry()
                .await
                .map_err(|e| format!("Read local entry failed: {e}"))?
            {
                let name = entry.file_name().to_string_lossy().to_string();
                let child_local = entry.path();
                let child_remote = join_posix(remote_path, &name);
                Self::plan_upload(sftp, &child_local, &child_remote, jobs).await?;
            }
            Ok(())
        })
    }

    fn plan_download<'a>(
        sftp: &'a SftpSession,
        remote_path: &'a str,
        local_path: &'a Path,
        jobs: &'a mut Vec<FileJob>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let meta = sftp
                .metadata(remote_path)
                .await
                .map_err(|e| format!("Stat remote '{remote_path}' failed: {e}"))?;
            if !meta.is_dir() {
                jobs.push(FileJob {
                    from: remote_path.to_string(),
                    to: local_path.to_string_lossy().to_string(),
                    bytes: meta.size.unwrap_or(0),
                });
                return Ok(());
            }
            fs::create_dir_all(local_path)
                .await
                .map_err(|e| format!("Create local dir '{}' failed: {e}", local_path.display()))?;
            let entries = Self::list_remote_with(sftp, remote_path).await?;
            for entry in entries {
                let child_remote = join_posix(remote_path, &entry.name);
                let child_local = local_path.join(&entry.name);
                Self::plan_download(sftp, &child_remote, &child_local, jobs).await?;
            }
            Ok(())
        })
    }
}

pub fn join_posix(base: &str, name: &str) -> String {
    if base == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", base.trim_end_matches('/'))
    }
}

pub fn parent_posix(p: &str) -> String {
    if p == "/" || p.is_empty() {
        return "/".to_string();
    }
    let mut pb = PathBuf::from(p);
    pb.pop();
    let s = pb.to_string_lossy().to_string();
    if s.is_empty() {
        "/".to_string()
    } else {
        s
    }
}

pub async fn list_local_dir(path: &str) -> Result<Vec<FileEntry>, String> {
    let mut dir = fs::read_dir(path)
        .await
        .map_err(|e| format!("Failed to read '{path}': {e}"))?;
    let mut entries = Vec::new();
    while let Some(entry) = dir
        .next_entry()
        .await
        .map_err(|e| format!("Read dir entry failed: {e}"))?
    {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let (is_dir, size, mtime) = match fs::metadata(entry.path()).await {
            Ok(meta) => {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                (meta.is_dir(), meta.len(), mtime)
            }
            Err(_) => {
                let is_dir = entry.file_type().await.map(|t| t.is_dir()).unwrap_or(false);
                (is_dir, 0, 0)
            }
        };
        entries.push(FileEntry {
            name,
            is_dir,
            size,
            mtime,
        });
    }
    entries.sort_by(|a, b| match (a.is_dir, b.is_dir) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
    });
    Ok(entries)
}

pub async fn exec_local_script(cwd: &str, script: &str) -> Result<(String, String, i32), String> {
    let child = tokio::process::Command::new("/bin/bash")
        .arg("-c")
        .arg(script)
        .current_dir(cwd)
        .output();

    let output = tokio::time::timeout(Duration::from_secs(120), child)
        .await
        .map_err(|_| "Local script timed out after 120s".to_string())?
        .map_err(|e| format!("Failed to execute local script: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let exit_code = output.status.code().unwrap_or(1);
    Ok((stdout, stderr, exit_code))
}

pub fn normalize_posix_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if trimmed.starts_with('/') {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn is_recoverable_sftp_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    if lower.contains("no such file")
        || lower.contains("permission denied")
        || lower.contains("not a directory")
    {
        return false;
    }
    lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("eof")
        || lower.contains("closed")
        || lower.contains("dropped")
        || lower.contains("broken pipe")
        || lower.contains("connection reset")
        || lower.contains("unexpected")
        || lower.contains("io error")
        || lower.contains("channel")
        || lower.contains("ssh")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_posix_path() {
        assert_eq!(normalize_posix_path(""), "/");
        assert_eq!(normalize_posix_path("/"), "/");
        assert_eq!(normalize_posix_path("///"), "/");
        assert_eq!(normalize_posix_path("/var/www/html/"), "/var/www/html");
        assert_eq!(normalize_posix_path("/var//www/./html"), "/var/www/html");
        assert_eq!(normalize_posix_path("/var/www/html/.."), "/var/www");
        assert_eq!(normalize_posix_path("var/www/html/"), "var/www/html");
        assert_eq!(normalize_posix_path("."), ".");
    }

    #[test]
    fn test_is_recoverable_sftp_error() {
        assert!(!is_recoverable_sftp_error(
            "Failed to list '/var/www/html': Permission denied"
        ));
        assert!(!is_recoverable_sftp_error(
            "Failed to list '/var/www/missing': No such file or directory"
        ));
        assert!(!is_recoverable_sftp_error(
            "Failed to list '/etc/hosts': Not a directory"
        ));
        assert!(is_recoverable_sftp_error(
            "Failed to list '/var/www/html': Unexpected EOF"
        ));
        assert!(is_recoverable_sftp_error(
            "Failed to list '/var/www/html': Request timed out (Timeout)"
        ));
        assert!(is_recoverable_sftp_error(
            "Failed to list '/var/www/html': UnexpectedBehavior(\"sender dropped\")"
        ));
        assert!(is_recoverable_sftp_error(
            "Failed to list '/var/www': SSH channel closed"
        ));
    }
}
