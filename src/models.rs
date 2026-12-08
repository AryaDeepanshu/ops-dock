use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub color: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthType {
    Password,
    Key,
}

impl AuthType {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthType::Password => "password",
            AuthType::Key => "key",
        }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "password" => Ok(AuthType::Password),
            "key" => Ok(AuthType::Key),
            other => Err(format!("Invalid auth_type: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Server {
    pub id: String,
    pub label: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_type: AuthType,
    pub project_id: Option<String>,
    pub jump_host_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct ServerInput {
    pub label: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_type: AuthType,
    pub secret: Option<String>,
    pub project_id: Option<String>,
    pub jump_host_id: Option<String>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ServerConnectConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    #[zeroize(skip)]
    pub auth_type: AuthType,
    pub secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandItem {
    pub id: String,
    pub server_id: String,
    pub parent_id: Option<String>,
    pub label: String,
    pub script: String,
    pub run_on_connect: bool,
    pub run_order: Option<i64>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SftpMapping {
    pub id: String,
    pub server_id: String,
    pub label: String,
    pub local_path: String,
    pub remote_path: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecContext {
    Local,
    Remote,
}

impl ExecContext {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExecContext::Local => "local",
            ExecContext::Remote => "remote",
        }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "local" => Ok(ExecContext::Local),
            "remote" => Ok(ExecContext::Remote),
            other => Err(format!("Invalid exec_context: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MappingStep {
    pub id: String,
    pub mapping_id: String,
    pub parent_id: Option<String>,
    pub label: String,
    pub script: String,
    pub exec_context: ExecContext,
    pub run_order: Option<i64>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: i64,
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub file_name: String,
    pub file_transferred: u64,
    pub file_bytes: u64,
    pub index: usize,
    pub count: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
}
