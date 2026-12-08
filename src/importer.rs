use std::collections::HashMap;
use std::path::{Path, PathBuf};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use pbkdf2::pbkdf2_hmac;
use scrypt::{scrypt, Params as ScryptParams};
use serde::Deserialize;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::db::VaultDb;
use crate::models::{AuthType, ExecContext};

const ELECTRON_CHECK_PLAINTEXT: &[u8] = b"DEPLOYMENT_ASSISTANT_V1";
const ELECTRON_PBKDF2_ITERS: u32 = 200_000;
const MIGRATION_FILENAME: &str = "electron-migration.json";

#[derive(Debug, Clone)]
pub struct ImportSummary {
    pub projects: usize,
    pub servers: usize,
    pub commands: usize,
    pub mappings: usize,
    pub fingerprints: usize,
    pub undecryptable_servers: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ElectronDump {
    #[serde(default)]
    app_config: Vec<AppConfigRow>,
    #[serde(default)]
    projects: Vec<ProjectRow>,
    #[serde(default)]
    servers: Vec<ServerRow>,
    #[serde(default)]
    commands: Vec<CommandRow>,
    #[serde(default)]
    sftp_mappings: Vec<MappingRow>,
    #[serde(default)]
    mapping_steps: Vec<MappingStepRow>,
    #[serde(default)]
    host_fingerprints: Vec<FingerprintRow>,
}

#[derive(Debug, Deserialize)]
struct AppConfigRow {
    key: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct CheckJson {
    data: String,
    iv: String,
    tag: String,
}

#[derive(Debug, Deserialize)]
struct KdfJson {
    algorithm: String,
}

#[derive(Debug, Deserialize)]
struct ProjectRow {
    id: String,
    name: String,
    color: String,
    created_at: String,
}

#[derive(Debug, Deserialize)]
struct ServerRow {
    id: String,
    label: String,
    host: String,
    port: u16,
    username: String,
    auth_type: String,
    secret_enc: String,
    secret_iv: String,
    secret_tag: String,
    project_id: Option<String>,
    jump_host_id: Option<String>,
    created_at: String,
    updated_at: String,
}

#[derive(Debug, Deserialize)]
struct CommandRow {
    id: String,
    server_id: String,
    parent_id: Option<String>,
    label: String,
    script: String,
    run_on_connect: bool,
    run_order: Option<i64>,
    created_at: String,
}

#[derive(Debug, Deserialize)]
struct MappingRow {
    id: String,
    server_id: String,
    label: String,
    local_path: String,
    remote_path: String,
    created_at: String,
}

#[derive(Debug, Deserialize)]
struct MappingStepRow {
    id: String,
    mapping_id: String,
    parent_id: Option<String>,
    label: String,
    script: String,
    exec_context: String,
    run_order: Option<i64>,
    created_at: String,
}

#[derive(Debug, Deserialize)]
struct FingerprintRow {
    host: String,
    port: u16,
    fingerprint: String,
}

pub fn default_migration_file(db: &VaultDb) -> Option<PathBuf> {
    let dir = db.db_path().parent()?;
    let p = dir.join(MIGRATION_FILENAME);
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

fn derive_electron_key(
    password: &str,
    salt: &[u8],
    algo: &str,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut key = Zeroizing::new([0u8; 32]);
    if algo == "scrypt" {
        let params = ScryptParams::RECOMMENDED; // log_n = 17 (2^17), r = 8, p = 1
        scrypt(password.as_bytes(), salt, &params, key.as_mut())
            .map_err(|e| format!("Electron scrypt key derivation failed: {e}"))?;
    } else if algo == "pbkdf2" {
        pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, ELECTRON_PBKDF2_ITERS, key.as_mut());
    } else {
        return Err(format!("Unsupported Electron KDF algorithm: {algo}"));
    }
    Ok(key)
}

fn decrypt_electron_gcm(
    key: &[u8; 32],
    iv: &[u8],
    data: &[u8],
    tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    if iv.len() != 12 {
        return Err("Invalid Electron IV length".to_string());
    }
    if tag.len() != 16 {
        return Err("Invalid Electron GCM tag length".to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("Cipher init error: {e}"))?;
    let mut combined = Zeroizing::new(Vec::with_capacity(data.len() + tag.len()));
    combined.extend_from_slice(data);
    combined.extend_from_slice(tag);

    let plain = cipher
        .decrypt(
            Nonce::from_slice(iv),
            Payload {
                msg: combined.as_slice(),
                aad: b"",
            },
        )
        .map_err(|_| "Incorrect Electron master password (decryption failed)".to_string())?;
    Ok(Zeroizing::new(plain))
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("Invalid hex string length".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks_exact(2) {
        let hi = (chunk[0] as char)
            .to_digit(16)
            .ok_or_else(|| "Invalid hex character".to_string())?;
        let lo = (chunk[1] as char)
            .to_digit(16)
            .ok_or_else(|| "Invalid hex character".to_string())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

pub fn import_electron_dump(
    db: &VaultDb,
    dump_path: &Path,
    electron_password: &str,
) -> Result<ImportSummary, String> {
    if electron_password.is_empty() {
        return Err("Electron master password is required".to_string());
    }
    let raw = std::fs::read_to_string(dump_path)
        .map_err(|e| format!("Failed to read '{}': {e}", dump_path.display()))?;
    let dump: ElectronDump =
        serde_json::from_str(&raw).map_err(|e| format!("Invalid Electron export JSON: {e}"))?;

    let cfg: HashMap<&str, &str> = dump
        .app_config
        .iter()
        .map(|r| (r.key.as_str(), r.value.as_str()))
        .collect();

    let salt_hex = cfg
        .get("master_key_salt")
        .ok_or_else(|| "Missing master_key_salt in Electron export".to_string())?;
    let check_str = cfg
        .get("master_key_check")
        .ok_or_else(|| "Missing master_key_check in Electron export".to_string())?;
    let algo = match cfg.get("kdf_params") {
        Some(v) => serde_json::from_str::<KdfJson>(v)
            .map(|k| k.algorithm)
            .unwrap_or_else(|_| "scrypt".to_string()),
        None => "pbkdf2".to_string(),
    };

    let salt = hex_decode(salt_hex)?;
    let check: CheckJson = serde_json::from_str(check_str)
        .map_err(|e| format!("Invalid master_key_check JSON: {e}"))?;
    let check_iv = hex_decode(&check.iv)?;
    let check_data = hex_decode(&check.data)?;
    let check_tag = hex_decode(&check.tag)?;

    let e_key = derive_electron_key(electron_password, &salt, &algo)?;
    let check_plain = decrypt_electron_gcm(&e_key, &check_iv, &check_data, &check_tag)
        .map_err(|_| "Incorrect Electron master password (key verification failed)".to_string())?;
    if check_plain.as_slice() != ELECTRON_CHECK_PLAINTEXT {
        return Err("Incorrect Electron master password (verification mismatch)".to_string());
    }

    // Decrypt all server secrets; if an old server row was encrypted under a prior
    // Electron vault key, preserve the server profile with an empty secret so the user
    // can re-enter it rather than aborting the entire import.
    let mut decrypted_servers = Vec::with_capacity(dump.servers.len());
    let mut undecryptable_servers = Vec::new();
    for srv in &dump.servers {
        let iv = hex_decode(&srv.secret_iv)?;
        let data = hex_decode(&srv.secret_enc)?;
        let tag = hex_decode(&srv.secret_tag)?;
        let secret = match decrypt_electron_gcm(&e_key, &iv, &data, &tag) {
            Ok(plain_bytes) => Zeroizing::new(
                String::from_utf8(plain_bytes.to_vec())
                    .map_err(|_| format!("Server '{}' secret is not valid UTF-8", srv.label))?,
            ),
            Err(_) => {
                undecryptable_servers.push(srv.label.clone());
                Zeroizing::new(String::new())
            }
        };
        let auth_type = AuthType::from_str(&srv.auth_type)?;
        decrypted_servers.push((srv, auth_type, secret));
    }

    let mut summary = ImportSummary {
        projects: 0,
        servers: 0,
        commands: 0,
        mappings: 0,
        fingerprints: 0,
        undecryptable_servers,
    };

    for p in &dump.projects {
        if db.import_project(&p.id, &p.name, &p.color, &p.created_at)? {
            summary.projects += 1;
        }
    }

    // Insert servers without jump_host_id first to satisfy self-FK ordering, then set jump_host_id
    for (srv, auth_type, secret) in &decrypted_servers {
        if db.import_server(
            &srv.id,
            &srv.label,
            &srv.host,
            srv.port,
            &srv.username,
            *auth_type,
            secret.as_str(),
            srv.project_id.as_deref(),
            &srv.created_at,
            &srv.updated_at,
        )? {
            summary.servers += 1;
        }
    }
    for (srv, _, _) in &decrypted_servers {
        if let Some(jhid) = srv.jump_host_id.as_deref() {
            let _ = db.set_server_jump_host(&srv.id, jhid);
        }
    }

    // Insert parent commands first, then children
    for cmd in dump.commands.iter().filter(|c| c.parent_id.is_none()) {
        if db.import_command(
            &cmd.id,
            &cmd.server_id,
            None,
            &cmd.label,
            &cmd.script,
            cmd.run_on_connect,
            cmd.run_order,
            &cmd.created_at,
        )? {
            summary.commands += 1;
        }
    }
    for cmd in dump.commands.iter().filter(|c| c.parent_id.is_some()) {
        if db.import_command(
            &cmd.id,
            &cmd.server_id,
            cmd.parent_id.as_deref(),
            &cmd.label,
            &cmd.script,
            cmd.run_on_connect,
            cmd.run_order,
            &cmd.created_at,
        )? {
            summary.commands += 1;
        }
    }

    for m in &dump.sftp_mappings {
        if db.import_sftp_mapping(
            &m.id,
            &m.server_id,
            &m.label,
            &m.local_path,
            &m.remote_path,
            &m.created_at,
        )? {
            summary.mappings += 1;
        }
    }

    for step in dump.mapping_steps.iter().filter(|s| s.parent_id.is_none()) {
        let ctx = ExecContext::from_str(&step.exec_context).unwrap_or(ExecContext::Local);
        let _ = db.import_mapping_step(
            &step.id,
            &step.mapping_id,
            None,
            &step.label,
            &step.script,
            ctx,
            step.run_order,
            &step.created_at,
        );
    }
    for step in dump.mapping_steps.iter().filter(|s| s.parent_id.is_some()) {
        let ctx = ExecContext::from_str(&step.exec_context).unwrap_or(ExecContext::Local);
        let _ = db.import_mapping_step(
            &step.id,
            &step.mapping_id,
            step.parent_id.as_deref(),
            &step.label,
            &step.script,
            ctx,
            step.run_order,
            &step.created_at,
        );
    }

    for fp in &dump.host_fingerprints {
        db.upsert_host_fingerprint(&fp.host, fp.port, &fp.fingerprint)?;
        summary.fingerprints += 1;
    }

    // Remove staging file in Application Support after successful import
    if dump_path
        .file_name()
        .and_then(|n| n.to_str())
        == Some(MIGRATION_FILENAME)
    {
        let _ = std::fs::remove_file(dump_path);
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn node_scrypt_and_pbkdf2_match_rust() {
        let salt = [0x42u8; 32];
        let k_scrypt = derive_electron_key("old-electron-pw", &salt, "scrypt").unwrap();
        assert_eq!(
            hex_encode(k_scrypt.as_ref()),
            "8103b7e3fbdfa2c8eed3f09015d70e3165d582ff116637f3a021f4bf1392e5ae"
        );
        let k_pbkdf2 = derive_electron_key("old-electron-pw", &salt, "pbkdf2").unwrap();
        assert_eq!(
            hex_encode(k_pbkdf2.as_ref()),
            "c75a90ef465711de859ca50bea57716ee2efa2b8395362976f406916d0f6795c"
        );
    }

    #[test]
    fn electron_scrypt_dump_imports_and_reencrypts() {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("da_import_test_{uniq}"));
        let db = VaultDb::open_in_dir(&dir).unwrap();
        db.unlock("new-rust-pw").unwrap();

        let e_salt = [0x42u8; 32];
        let e_key = derive_electron_key("old-electron-pw", &e_salt, "scrypt").unwrap();

        let encrypt_electron = |plain: &[u8], iv_byte: u8| -> (String, String, String) {
            let cipher = Aes256Gcm::new_from_slice(e_key.as_ref()).unwrap();
            let iv = [iv_byte; 12];
            let ct = cipher
                .encrypt(Nonce::from_slice(&iv), Payload { msg: plain, aad: b"" })
                .unwrap();
            let split = ct.len() - 16;
            (hex_encode(&ct[..split]), hex_encode(&iv), hex_encode(&ct[split..]))
        };

        let (c_data, c_iv, c_tag) = encrypt_electron(ELECTRON_CHECK_PLAINTEXT, 0x11);
        let (s_data, s_iv, s_tag) = encrypt_electron(b"my-ssh-secret", 0x22);

        let check_json = format!(r#"{{"data":"{c_data}","iv":"{c_iv}","tag":"{c_tag}"}}"#);
        let dump_json = serde_json::json!({
            "app_config": [
                {"key": "master_key_salt", "value": hex_encode(&e_salt)},
                {"key": "kdf_params", "value": r#"{"algorithm":"scrypt"}"#},
                {"key": "master_key_check", "value": check_json}
            ],
            "projects": [
                {"id": "p1", "name": "Prod", "color": "#3b82f6", "created_at": "2026-01-01T00:00:00Z"}
            ],
            "servers": [
                {
                    "id": "s1",
                    "label": "Web1",
                    "host": "10.0.0.5",
                    "port": 22,
                    "username": "ubuntu",
                    "auth_type": "password",
                    "secret_enc": s_data,
                    "secret_iv": s_iv,
                    "secret_tag": s_tag,
                    "project_id": "p1",
                    "jump_host_id": null,
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z"
                }
            ],
            "commands": [
                {"id": "c1", "server_id": "s1", "parent_id": null, "label": "Deploy", "script": "", "run_on_connect": false, "run_order": 0, "created_at": "2026-01-01T00:00:00Z"},
                {"id": "c2", "server_id": "s1", "parent_id": "c1", "label": "Status", "script": "uptime", "run_on_connect": false, "run_order": 0, "created_at": "2026-01-01T00:00:00Z"}
            ],
            "sftp_mappings": [],
            "mapping_steps": [],
            "host_fingerprints": [
                {"host": "10.0.0.5", "port": 22, "fingerprint": "SHA256:abc"}
            ]
        });

        let dump_path = dir.join("custom-dump.json");
        std::fs::write(&dump_path, dump_json.to_string()).unwrap();

        // Wrong Electron password must fail
        assert!(import_electron_dump(&db, &dump_path, "wrong-pw").is_err());

        // Correct Electron password imports everything and re-encrypts with Rust vault key
        let summary = import_electron_dump(&db, &dump_path, "old-electron-pw").unwrap();
        assert_eq!(summary.projects, 1);
        assert_eq!(summary.servers, 1);
        assert_eq!(summary.commands, 2);
        assert_eq!(summary.fingerprints, 1);

        let cfg = db.load_server_config("s1").unwrap();
        assert_eq!(cfg.secret, "my-ssh-secret");
        assert_eq!(db.get_host_fingerprint("10.0.0.5", 22).unwrap().as_deref(), Some("SHA256:abc"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
