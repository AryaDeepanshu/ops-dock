use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{EncryptedBlob, VaultCrypto, KEY_CHECK_PLAINTEXT};
use crate::models::{
    AuthType, CommandItem, ExecContext, MappingStep, Project, Server, ServerConnectConfig,
    ServerInput, SftpMapping,
};

const APP_DIR_NAME: &str = "com.opsdock.app";
const LEGACY_APP_DIR_NAME: &str = "com.deployment-assistant.app";
const DB_FILE_NAME: &str = "vault.db";
const SALT_CONFIG_KEY: &str = "master_key_salt";
const CHECK_CONFIG_KEY: &str = "master_key_check";
const CHECK_AAD: &[u8] = b"app_config:master_key_check";

#[derive(Clone)]
pub struct VaultDb {
    conn: Arc<Mutex<Connection>>,
    crypto: Arc<Mutex<VaultCrypto>>,
    db_path: PathBuf,
}

impl VaultDb {
    pub fn open_default() -> Result<Self, String> {
        let base = dirs::data_local_dir()
            .ok_or_else(|| "Unable to determine Application Support directory".to_string())?;
        let app_dir = base.join(APP_DIR_NAME);
        let legacy_dir = base.join(LEGACY_APP_DIR_NAME);
        if !app_dir.join(DB_FILE_NAME).exists() && legacy_dir.join(DB_FILE_NAME).exists() {
            fs::create_dir_all(&app_dir)
                .map_err(|e| format!("Failed to create app storage dir: {e}"))?;
            let _ = fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o700));
            for suffix in ["", "-wal", "-shm"] {
                let src = legacy_dir.join(format!("{DB_FILE_NAME}{suffix}"));
                let dst = app_dir.join(format!("{DB_FILE_NAME}{suffix}"));
                if src.exists() && fs::copy(&src, &dst).is_ok() {
                    let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o600));
                }
            }
        }
        Self::open_in_dir(&app_dir)
    }

    pub fn open_in_dir(app_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(app_dir)
            .map_err(|e| format!("Failed to create app storage dir: {e}"))?;
        // Restrict app storage directory to current user only (0700)
        fs::set_permissions(app_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Failed to set dir permissions: {e}"))?;

        let db_path = app_dir.join(DB_FILE_NAME);
        let conn = Connection::open(&db_path)
            .map_err(|e| format!("Failed to open internal vault DB: {e}"))?;

        // Restrict DB file to current user read/write only (0600)
        if db_path.exists() {
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("Failed to set vault DB permissions: {e}"))?;
        }

        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;
             PRAGMA journal_mode = WAL;",
        )
        .map_err(|e| format!("Failed to configure SQLite pragmas: {e}"))?;

        Self::init_schema(&conn)?;

        // Also lock down WAL/SHM files if created
        for suffix in ["-wal", "-shm"] {
            let aux = PathBuf::from(format!("{}{suffix}", db_path.display()));
            if aux.exists() {
                let _ = fs::set_permissions(&aux, fs::Permissions::from_mode(0o600));
            }
        }

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            crypto: Arc::new(Mutex::new(VaultCrypto::new())),
            db_path,
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn init_schema(conn: &Connection) -> Result<(), String> {
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS app_config (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS projects (
                id         TEXT PRIMARY KEY,
                name       TEXT NOT NULL,
                color      TEXT NOT NULL DEFAULT '#3b82f6',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS servers (
                id           TEXT PRIMARY KEY,
                label        TEXT NOT NULL,
                host         TEXT NOT NULL,
                port         INTEGER NOT NULL DEFAULT 22,
                username     TEXT NOT NULL,
                auth_type    TEXT NOT NULL CHECK (auth_type IN ('password', 'key')),
                secret_nonce BLOB NOT NULL,
                secret_enc   BLOB NOT NULL,
                project_id   TEXT REFERENCES projects(id) ON DELETE SET NULL,
                jump_host_id TEXT REFERENCES servers(id) ON DELETE SET NULL,
                created_at   TEXT NOT NULL,
                updated_at   TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS commands (
                id             TEXT PRIMARY KEY,
                server_id      TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                parent_id      TEXT REFERENCES commands(id) ON DELETE CASCADE,
                label          TEXT NOT NULL,
                script         TEXT NOT NULL DEFAULT '',
                run_on_connect INTEGER NOT NULL DEFAULT 0,
                run_order      INTEGER,
                created_at     TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS command_history (
                id          TEXT PRIMARY KEY,
                server_id   TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                command_id  TEXT REFERENCES commands(id) ON DELETE SET NULL,
                raw_command TEXT NOT NULL,
                ran_at      TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sftp_mappings (
                id          TEXT PRIMARY KEY,
                server_id   TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                label       TEXT NOT NULL,
                local_path  TEXT NOT NULL,
                remote_path TEXT NOT NULL,
                created_at  TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mapping_steps (
                id           TEXT PRIMARY KEY,
                mapping_id   TEXT NOT NULL REFERENCES sftp_mappings(id) ON DELETE CASCADE,
                parent_id    TEXT REFERENCES mapping_steps(id) ON DELETE CASCADE,
                label        TEXT NOT NULL,
                script       TEXT NOT NULL DEFAULT '',
                exec_context TEXT NOT NULL DEFAULT 'local' CHECK (exec_context IN ('local', 'remote')),
                run_order    INTEGER,
                created_at   TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS host_fingerprints (
                id          TEXT PRIMARY KEY,
                host        TEXT NOT NULL,
                port        INTEGER NOT NULL,
                fingerprint TEXT NOT NULL,
                created_at  TEXT NOT NULL,
                updated_at  TEXT NOT NULL,
                UNIQUE (host, port)
            );

            CREATE TABLE IF NOT EXISTS transfer_log (
                id          TEXT PRIMARY KEY,
                server_id   TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
                direction   TEXT NOT NULL CHECK (direction IN ('upload', 'download')),
                local_path  TEXT NOT NULL,
                remote_path TEXT NOT NULL,
                size_bytes  INTEGER,
                status      TEXT NOT NULL CHECK (status IN ('pending', 'in_progress', 'done', 'failed')),
                started_at  TEXT NOT NULL,
                finished_at TEXT
            );
            ",
        )
        .map_err(|e| format!("Failed to initialize vault schema: {e}"))
    }

    // ── Auth / Vault Lock ────────────────────────────────────────────────────

    pub fn is_first_run(&self) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let existing: Option<String> = conn
            .query_row(
                "SELECT value FROM app_config WHERE key = ?1",
                params![CHECK_CONFIG_KEY],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("Failed to query app_config: {e}"))?;
        Ok(existing.is_none())
    }

    #[allow(dead_code)]
    pub fn is_unlocked(&self) -> bool {
        self.crypto
            .lock()
            .map(|c| c.is_unlocked())
            .unwrap_or(false)
    }

    pub fn lock(&self) {
        if let Ok(mut c) = self.crypto.lock() {
            c.lock();
        }
    }

    pub fn unlock(&self, master_password: &str) -> Result<(), String> {
        if master_password.is_empty() {
            return Err("Master password cannot be empty".to_string());
        }

        let (salt_opt, check_opt) = {
            let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
            let salt_opt: Option<String> = conn
                .query_row(
                    "SELECT value FROM app_config WHERE key = ?1",
                    params![SALT_CONFIG_KEY],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| format!("DB query error: {e}"))?;
            let check_opt: Option<String> = conn
                .query_row(
                    "SELECT value FROM app_config WHERE key = ?1",
                    params![CHECK_CONFIG_KEY],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| format!("DB query error: {e}"))?;
            (salt_opt, check_opt)
        };

        match (salt_opt, check_opt) {
            (None, None) => {
                // First run: derive Argon2id key, encrypt verification token, persist atomically
                let salt = VaultCrypto::generate_salt();
                let key = VaultCrypto::derive_key(master_password, &salt)?;

                let mut tmp_crypto = VaultCrypto::new();
                tmp_crypto.set_session_key(key);
                let check_blob = tmp_crypto.encrypt_with_aad(KEY_CHECK_PLAINTEXT, CHECK_AAD)?;

                let salt_hex = hex_encode(&salt);
                let check_str = format!(
                    "{}:{}",
                    hex_encode(&check_blob.nonce),
                    hex_encode(&check_blob.ciphertext)
                );

                {
                    let mut conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
                    let tx = conn
                        .transaction()
                        .map_err(|e| format!("Transaction error: {e}"))?;
                    tx.execute(
                        "INSERT INTO app_config (key, value) VALUES (?1, ?2)",
                        params![SALT_CONFIG_KEY, salt_hex],
                    )
                    .map_err(|e| format!("Failed to save salt: {e}"))?;
                    tx.execute(
                        "INSERT INTO app_config (key, value) VALUES (?1, ?2)",
                        params![CHECK_CONFIG_KEY, check_str],
                    )
                    .map_err(|e| format!("Failed to save key check: {e}"))?;
                    tx.commit()
                        .map_err(|e| format!("Failed to commit vault init: {e}"))?;
                }

                // Re-derive or move key into main VaultCrypto
                let final_key = VaultCrypto::derive_key(master_password, &salt)?;
                let mut crypto = self.crypto.lock().map_err(|_| "Crypto lock poisoned".to_string())?;
                crypto.set_session_key(final_key);
                Ok(())
            }
            (Some(salt_hex), Some(check_str)) => {
                let salt = hex_decode(&salt_hex)?;
                let (nonce_hex, ct_hex) = check_str
                    .split_once(':')
                    .ok_or_else(|| "Corrupted vault verification record".to_string())?;
                let check_blob = EncryptedBlob {
                    nonce: hex_decode(nonce_hex)?,
                    ciphertext: hex_decode(ct_hex)?,
                };

                let key = VaultCrypto::derive_key(master_password, &salt)?;
                let mut crypto = self.crypto.lock().map_err(|_| "Crypto lock poisoned".to_string())?;
                crypto.set_session_key(key);

                match crypto.decrypt_with_aad(&check_blob, CHECK_AAD) {
                    Ok(plain) if plain.as_slice() == KEY_CHECK_PLAINTEXT => Ok(()),
                    _ => {
                        crypto.lock();
                        Err("Incorrect master password".to_string())
                    }
                }
            }
            _ => Err("Vault configuration is incomplete or corrupted".to_string()),
        }
    }

    // ── Projects ─────────────────────────────────────────────────────────────

    pub fn list_projects(&self) -> Result<Vec<Project>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare("SELECT id, name, color, created_at FROM projects ORDER BY name ASC")
            .map_err(|e| format!("Prepare failed: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(Project {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    color: row.get(2)?,
                    created_at: row.get(3)?,
                })
            })
            .map_err(|e| format!("Query failed: {e}"))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("Row decode error: {e}"))?);
        }
        Ok(out)
    }

    pub fn create_project(&self, name: &str, color: &str) -> Result<Project, String> {
        let project = Project {
            id: Uuid::new_v4().to_string(),
            name: name.trim().to_string(),
            color: color.trim().to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO projects (id, name, color, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![project.id, project.name, project.color, project.created_at],
        )
        .map_err(|e| format!("Failed to create project: {e}"))?;
        Ok(project)
    }

    pub fn delete_project(&self, id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute("DELETE FROM projects WHERE id = ?1", params![id])
            .map_err(|e| format!("Failed to delete project: {e}"))?;
        Ok(())
    }

    // ── Servers ──────────────────────────────────────────────────────────────

    pub fn list_servers(&self) -> Result<Vec<Server>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, label, host, port, username, auth_type, project_id, jump_host_id, created_at, updated_at
                 FROM servers ORDER BY label ASC",
            )
            .map_err(|e| format!("Prepare failed: {e}"))?;

        let rows = stmt
            .query_map([], |row| {
                let auth_str: String = row.get(5)?;
                Ok(Server {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    host: row.get(2)?,
                    port: row.get::<_, i64>(3)? as u16,
                    username: row.get(4)?,
                    auth_type: AuthType::from_str(&auth_str).unwrap_or(AuthType::Password),
                    project_id: row.get(6)?,
                    jump_host_id: row.get(7)?,
                    created_at: row.get(8)?,
                    updated_at: row.get(9)?,
                })
            })
            .map_err(|e| format!("Query failed: {e}"))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("Row decode error: {e}"))?);
        }
        Ok(out)
    }

    pub fn create_server(&self, input: &ServerInput) -> Result<Server, String> {
        let secret = input
            .secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Secret (password or key path) is required".to_string())?;

        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let aad = format!("server:{id}");

        let enc = {
            let crypto = self.crypto.lock().map_err(|_| "Crypto lock poisoned".to_string())?;
            crypto.encrypt_string(secret, aad.as_bytes())?
        };

        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO servers (id, label, host, port, username, auth_type, secret_nonce, secret_enc, project_id, jump_host_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                id,
                input.label.trim(),
                input.host.trim(),
                input.port as i64,
                input.username.trim(),
                input.auth_type.as_str(),
                enc.nonce,
                enc.ciphertext,
                input.project_id,
                input.jump_host_id,
                now,
                now,
            ],
        )
        .map_err(|e| format!("Failed to create server: {e}"))?;

        Ok(Server {
            id,
            label: input.label.trim().to_string(),
            host: input.host.trim().to_string(),
            port: input.port,
            username: input.username.trim().to_string(),
            auth_type: input.auth_type,
            project_id: input.project_id.clone(),
            jump_host_id: input.jump_host_id.clone(),
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub fn update_server(&self, id: &str, input: &ServerInput) -> Result<(), String> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;

        if let Some(secret) = input.secret.as_deref().filter(|s| !s.is_empty()) {
            let aad = format!("server:{id}");
            let enc = {
                let crypto = self.crypto.lock().map_err(|_| "Crypto lock poisoned".to_string())?;
                crypto.encrypt_string(secret, aad.as_bytes())?
            };
            conn.execute(
                "UPDATE servers
                 SET label = ?1, host = ?2, port = ?3, username = ?4, auth_type = ?5,
                     secret_nonce = ?6, secret_enc = ?7, project_id = ?8, jump_host_id = ?9, updated_at = ?10
                 WHERE id = ?11",
                params![
                    input.label.trim(),
                    input.host.trim(),
                    input.port as i64,
                    input.username.trim(),
                    input.auth_type.as_str(),
                    enc.nonce,
                    enc.ciphertext,
                    input.project_id,
                    input.jump_host_id,
                    now,
                    id,
                ],
            )
            .map_err(|e| format!("Failed to update server: {e}"))?;
        } else {
            conn.execute(
                "UPDATE servers
                 SET label = ?1, host = ?2, port = ?3, username = ?4, auth_type = ?5,
                     project_id = ?6, jump_host_id = ?7, updated_at = ?8
                 WHERE id = ?9",
                params![
                    input.label.trim(),
                    input.host.trim(),
                    input.port as i64,
                    input.username.trim(),
                    input.auth_type.as_str(),
                    input.project_id,
                    input.jump_host_id,
                    now,
                    id,
                ],
            )
            .map_err(|e| format!("Failed to update server: {e}"))?;
        }
        Ok(())
    }

    pub fn delete_server(&self, id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute("DELETE FROM servers WHERE id = ?1", params![id])
            .map_err(|e| format!("Failed to delete server: {e}"))?;
        Ok(())
    }

    pub fn load_server_config(&self, id: &str) -> Result<ServerConnectConfig, String> {
        let (host, port, username, auth_type, nonce, ciphertext): (
            String,
            i64,
            String,
            String,
            Vec<u8>,
            Vec<u8>,
        ) = {
            let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
            conn.query_row(
                "SELECT host, port, username, auth_type, secret_nonce, secret_enc FROM servers WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| format!("DB query failed: {e}"))?
            .ok_or_else(|| "Server not found".to_string())?
        };

        let aad = format!("server:{id}");
        let secret: Zeroizing<String> = {
            let crypto = self.crypto.lock().map_err(|_| "Crypto lock poisoned".to_string())?;
            crypto.decrypt_string(
                &EncryptedBlob {
                    nonce,
                    ciphertext,
                },
                aad.as_bytes(),
            )?
        };

        Ok(ServerConnectConfig {
            host,
            port: port as u16,
            username,
            auth_type: AuthType::from_str(&auth_type)?,
            secret: secret.to_string(),
        })
    }

    // ── Host Key Fingerprints (TOFU) ─────────────────────────────────────────

    pub fn get_host_fingerprint(&self, host: &str, port: u16) -> Result<Option<String>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.query_row(
            "SELECT fingerprint FROM host_fingerprints WHERE host = ?1 AND port = ?2",
            params![host, port as i64],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("Failed to query host_fingerprints: {e}"))
    }

    pub fn upsert_host_fingerprint(&self, host: &str, port: u16, fingerprint: &str) -> Result<(), String> {
        let now = Utc::now().to_rfc3339();
        let id = Uuid::new_v4().to_string();
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO host_fingerprints (id, host, port, fingerprint, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(host, port) DO UPDATE SET fingerprint = excluded.fingerprint, updated_at = excluded.updated_at",
            params![id, host, port as i64, fingerprint, now, now],
        )
        .map_err(|e| format!("Failed to save host fingerprint: {e}"))?;
        Ok(())
    }

    // ── Commands / Playbook ──────────────────────────────────────────────────

    pub fn list_commands(&self, server_id: &str) -> Result<Vec<CommandItem>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, server_id, parent_id, label, script, run_on_connect, run_order, created_at
                 FROM commands
                 WHERE server_id = ?1
                 ORDER BY CASE WHEN run_order IS NULL THEN 1 ELSE 0 END, run_order ASC, created_at ASC",
            )
            .map_err(|e| format!("Prepare failed: {e}"))?;

        let rows = stmt
            .query_map(params![server_id], |row| {
                Ok(CommandItem {
                    id: row.get(0)?,
                    server_id: row.get(1)?,
                    parent_id: row.get(2)?,
                    label: row.get(3)?,
                    script: row.get(4)?,
                    run_on_connect: row.get::<_, i64>(5)? != 0,
                    run_order: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })
            .map_err(|e| format!("Query failed: {e}"))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("Row decode error: {e}"))?);
        }
        Ok(out)
    }

    pub fn create_command(
        &self,
        server_id: &str,
        parent_id: Option<&str>,
        label: &str,
        script: &str,
        run_order: Option<i64>,
    ) -> Result<CommandItem, String> {
        let item = CommandItem {
            id: Uuid::new_v4().to_string(),
            server_id: server_id.to_string(),
            parent_id: parent_id.map(str::to_string),
            label: label.trim().to_string(),
            script: script.to_string(),
            run_on_connect: false,
            run_order,
            created_at: Utc::now().to_rfc3339(),
        };
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO commands (id, server_id, parent_id, label, script, run_on_connect, run_order, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7)",
            params![
                item.id,
                item.server_id,
                item.parent_id,
                item.label,
                item.script,
                item.run_order,
                item.created_at
            ],
        )
        .map_err(|e| format!("Failed to create command: {e}"))?;
        Ok(item)
    }

    pub fn update_command(
        &self,
        id: &str,
        label: Option<&str>,
        script: Option<&str>,
        run_order: Option<i64>,
    ) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        if let Some(l) = label {
            conn.execute("UPDATE commands SET label = ?1 WHERE id = ?2", params![l, id])
                .map_err(|e| format!("Update label failed: {e}"))?;
        }
        if let Some(s) = script {
            conn.execute("UPDATE commands SET script = ?1 WHERE id = ?2", params![s, id])
                .map_err(|e| format!("Update script failed: {e}"))?;
        }
        if let Some(order) = run_order {
            conn.execute(
                "UPDATE commands SET run_order = ?1 WHERE id = ?2",
                params![order, id],
            )
            .map_err(|e| format!("Update run_order failed: {e}"))?;
        }
        Ok(())
    }

    pub fn delete_command(&self, id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute("DELETE FROM commands WHERE id = ?1", params![id])
            .map_err(|e| format!("Failed to delete command: {e}"))?;
        Ok(())
    }

    pub fn log_command_history(
        &self,
        server_id: &str,
        command_id: Option<&str>,
        raw_command: &str,
    ) -> Result<(), String> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO command_history (id, server_id, command_id, raw_command, ran_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, server_id, command_id, raw_command, now],
        )
        .map_err(|e| format!("Failed to log command history: {e}"))?;
        Ok(())
    }

    // ── SFTP Mappings & Steps ────────────────────────────────────────────────

    pub fn list_sftp_mappings(&self, server_id: &str) -> Result<Vec<SftpMapping>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, server_id, label, local_path, remote_path, created_at
                 FROM sftp_mappings WHERE server_id = ?1 ORDER BY label ASC",
            )
            .map_err(|e| format!("Prepare failed: {e}"))?;
        let rows = stmt
            .query_map(params![server_id], |row| {
                Ok(SftpMapping {
                    id: row.get(0)?,
                    server_id: row.get(1)?,
                    label: row.get(2)?,
                    local_path: row.get(3)?,
                    remote_path: row.get(4)?,
                    created_at: row.get(5)?,
                })
            })
            .map_err(|e| format!("Query failed: {e}"))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("Row decode error: {e}"))?);
        }
        Ok(out)
    }

    pub fn create_sftp_mapping(
        &self,
        server_id: &str,
        label: &str,
        local_path: &str,
        remote_path: &str,
    ) -> Result<SftpMapping, String> {
        let m = SftpMapping {
            id: Uuid::new_v4().to_string(),
            server_id: server_id.to_string(),
            label: label.trim().to_string(),
            local_path: local_path.to_string(),
            remote_path: remote_path.to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO sftp_mappings (id, server_id, label, local_path, remote_path, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![m.id, m.server_id, m.label, m.local_path, m.remote_path, m.created_at],
        )
        .map_err(|e| format!("Failed to create mapping: {e}"))?;
        Ok(m)
    }

    pub fn update_sftp_mapping(
        &self,
        id: &str,
        label: &str,
        local_path: &str,
        remote_path: &str,
    ) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "UPDATE sftp_mappings SET label = ?1, local_path = ?2, remote_path = ?3 WHERE id = ?4",
            params![label.trim(), local_path, remote_path, id],
        )
        .map_err(|e| format!("Failed to update mapping: {e}"))?;
        Ok(())
    }

    pub fn delete_sftp_mapping(&self, id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute("DELETE FROM sftp_mappings WHERE id = ?1", params![id])
            .map_err(|e| format!("Failed to delete mapping: {e}"))?;
        Ok(())
    }

    pub fn list_mapping_steps(&self, mapping_id: &str) -> Result<Vec<MappingStep>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, mapping_id, parent_id, label, script, exec_context, run_order, created_at
                 FROM mapping_steps
                 WHERE mapping_id = ?1
                 ORDER BY CASE WHEN run_order IS NULL THEN 1 ELSE 0 END, run_order ASC, created_at ASC",
            )
            .map_err(|e| format!("Prepare failed: {e}"))?;
        let rows = stmt
            .query_map(params![mapping_id], |row| {
                let ctx_str: String = row.get(5)?;
                Ok(MappingStep {
                    id: row.get(0)?,
                    mapping_id: row.get(1)?,
                    parent_id: row.get(2)?,
                    label: row.get(3)?,
                    script: row.get(4)?,
                    exec_context: ExecContext::from_str(&ctx_str).unwrap_or(ExecContext::Local),
                    run_order: row.get(6)?,
                    created_at: row.get(7)?,
                })
            })
            .map_err(|e| format!("Query failed: {e}"))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("Row decode error: {e}"))?);
        }
        Ok(out)
    }

    pub fn create_mapping_step(
        &self,
        mapping_id: &str,
        parent_id: Option<&str>,
        label: &str,
        script: &str,
        exec_context: ExecContext,
        run_order: Option<i64>,
    ) -> Result<MappingStep, String> {
        let step = MappingStep {
            id: Uuid::new_v4().to_string(),
            mapping_id: mapping_id.to_string(),
            parent_id: parent_id.map(str::to_string),
            label: label.trim().to_string(),
            script: script.to_string(),
            exec_context,
            run_order,
            created_at: Utc::now().to_rfc3339(),
        };
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO mapping_steps (id, mapping_id, parent_id, label, script, exec_context, run_order, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                step.id,
                step.mapping_id,
                step.parent_id,
                step.label,
                step.script,
                step.exec_context.as_str(),
                step.run_order,
                step.created_at
            ],
        )
        .map_err(|e| format!("Failed to create mapping step: {e}"))?;
        Ok(step)
    }

    pub fn update_mapping_step(
        &self,
        id: &str,
        label: &str,
        script: Option<&str>,
        exec_context: ExecContext,
    ) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        if let Some(s) = script {
            conn.execute(
                "UPDATE mapping_steps SET label = ?1, script = ?2, exec_context = ?3 WHERE id = ?4",
                params![label.trim(), s, exec_context.as_str(), id],
            )
            .map_err(|e| format!("Failed to update mapping step: {e}"))?;
        } else {
            conn.execute(
                "UPDATE mapping_steps SET label = ?1, exec_context = ?2 WHERE id = ?3",
                params![label.trim(), exec_context.as_str(), id],
            )
            .map_err(|e| format!("Failed to update mapping step: {e}"))?;
        }
        Ok(())
    }

    pub fn delete_mapping_step(&self, id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute("DELETE FROM mapping_steps WHERE id = ?1", params![id])
            .map_err(|e| format!("Failed to delete mapping step: {e}"))?;
        Ok(())
    }

    // ── Transfer log ─────────────────────────────────────────────────────────

    pub fn log_transfer(
        &self,
        server_id: &str,
        direction: &str,
        local_path: &str,
        remote_path: &str,
        size_bytes: u64,
        status: &str,
    ) -> Result<(), String> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO transfer_log (id, server_id, direction, local_path, remote_path, size_bytes, status, started_at, finished_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![id, server_id, direction, local_path, remote_path, size_bytes as i64, status, now, now],
        )
        .map_err(|e| format!("Failed to log transfer: {e}"))?;
        Ok(())
    }

    // ── Electron Vault Import ────────────────────────────────────────────────

    pub fn import_project(
        &self,
        id: &str,
        name: &str,
        color: &str,
        created_at: &str,
    ) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO projects (id, name, color, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![id, name, color, created_at],
            )
            .map_err(|e| format!("Failed to import project: {e}"))?;
        Ok(n > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn import_server(
        &self,
        id: &str,
        label: &str,
        host: &str,
        port: u16,
        username: &str,
        auth_type: AuthType,
        secret: &str,
        project_id: Option<&str>,
        created_at: &str,
        updated_at: &str,
    ) -> Result<bool, String> {
        let aad = format!("server:{id}");
        let enc = {
            let crypto = self.crypto.lock().map_err(|_| "Crypto lock poisoned".to_string())?;
            crypto.encrypt_string(secret, aad.as_bytes())?
        };
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO servers (id, label, host, port, username, auth_type, secret_nonce, secret_enc, project_id, jump_host_id, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11)",
                params![
                    id,
                    label,
                    host,
                    port as i64,
                    username,
                    auth_type.as_str(),
                    enc.nonce,
                    enc.ciphertext,
                    project_id,
                    created_at,
                    updated_at,
                ],
            )
            .map_err(|e| format!("Failed to import server: {e}"))?;
        Ok(n > 0)
    }

    pub fn set_server_jump_host(&self, id: &str, jump_host_id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "UPDATE servers SET jump_host_id = ?1 WHERE id = ?2",
            params![jump_host_id, id],
        )
        .map_err(|e| format!("Failed to set jump host: {e}"))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn import_command(
        &self,
        id: &str,
        server_id: &str,
        parent_id: Option<&str>,
        label: &str,
        script: &str,
        run_on_connect: bool,
        run_order: Option<i64>,
        created_at: &str,
    ) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO commands (id, server_id, parent_id, label, script, run_on_connect, run_order, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id,
                    server_id,
                    parent_id,
                    label,
                    script,
                    if run_on_connect { 1 } else { 0 },
                    run_order,
                    created_at,
                ],
            )
            .map_err(|e| format!("Failed to import command: {e}"))?;
        Ok(n > 0)
    }

    pub fn import_sftp_mapping(
        &self,
        id: &str,
        server_id: &str,
        label: &str,
        local_path: &str,
        remote_path: &str,
        created_at: &str,
    ) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO sftp_mappings (id, server_id, label, local_path, remote_path, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, server_id, label, local_path, remote_path, created_at],
            )
            .map_err(|e| format!("Failed to import mapping: {e}"))?;
        Ok(n > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn import_mapping_step(
        &self,
        id: &str,
        mapping_id: &str,
        parent_id: Option<&str>,
        label: &str,
        script: &str,
        exec_context: ExecContext,
        run_order: Option<i64>,
        created_at: &str,
    ) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO mapping_steps (id, mapping_id, parent_id, label, script, exec_context, run_order, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id,
                    mapping_id,
                    parent_id,
                    label,
                    script,
                    exec_context.as_str(),
                    run_order,
                    created_at,
                ],
            )
            .map_err(|e| format!("Failed to import mapping step: {e}"))?;
        Ok(n > 0)
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("Invalid hex length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks_exact(2) {
        let hi = (chunk[0] as char)
            .to_digit(16)
            .ok_or_else(|| "Invalid hex char".to_string())?;
        let lo = (chunk[1] as char)
            .to_digit(16)
            .ok_or_else(|| "Invalid hex char".to_string())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn vault_init_unlock_and_server_secret_encryption() {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("da_vault_test_{uniq}"));
        let db = VaultDb::open_in_dir(&dir).unwrap();

        assert!(db.is_first_run().unwrap());
        assert!(!db.is_unlocked());

        db.unlock("master-pass-123").unwrap();
        assert!(!db.is_first_run().unwrap());
        assert!(db.is_unlocked());

        let srv = db
            .create_server(&ServerInput {
                label: "Prod".into(),
                host: "10.0.0.1".into(),
                port: 22,
                username: "deploy".into(),
                auth_type: AuthType::Password,
                secret: Some("top-secret-ssh-pw".into()),
                project_id: None,
                jump_host_id: None,
            })
            .unwrap();

        // Lock and verify decryption is blocked
        db.lock();
        assert!(!db.is_unlocked());
        assert!(db.load_server_config(&srv.id).is_err());

        // Wrong password fails
        assert!(db.unlock("wrong-pass").is_err());
        assert!(!db.is_unlocked());

        // Correct password unlocks and decrypts
        db.unlock("master-pass-123").unwrap();
        let cfg = db.load_server_config(&srv.id).unwrap();
        assert_eq!(cfg.secret, "top-secret-ssh-pw");

        // Verify raw SQLite secret_enc does not contain plaintext
        {
            let conn = db.conn.lock().unwrap();
            let raw: Vec<u8> = conn
                .query_row(
                    "SELECT secret_enc FROM servers WHERE id = ?1",
                    params![srv.id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(!String::from_utf8_lossy(&raw).contains("top-secret-ssh-pw"));
        }

        // Verify 0600 file permissions on vault.db
        let mode = fs::metadata(db.db_path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let _ = fs::remove_dir_all(&dir);
    }
}
