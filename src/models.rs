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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSshCommand {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_type: AuthType,
    pub key_path: Option<String>,
    pub password: Option<String>,
    pub suggested_label: String,
}

fn shell_tokenize(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if ch == '\\' && q == '"' {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                } else {
                    cur.push(ch);
                }
                in_token = true;
            }
            None => {
                if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    in_token = true;
                } else if ch == '\\' {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                        in_token = true;
                    }
                } else if ch.is_whitespace() {
                    if in_token {
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                } else {
                    cur.push(ch);
                    in_token = true;
                }
            }
        }
    }
    if in_token {
        tokens.push(cur);
    }
    tokens
}

fn resolve_key_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest).to_string_lossy().to_string();
        }
    }
    if trimmed == "~" {
        if let Some(home) = dirs::home_dir() {
            return home.to_string_lossy().to_string();
        }
    }
    let p = std::path::Path::new(trimmed);
    if !p.is_absolute() && !trimmed.contains('/') {
        if let Some(home) = dirs::home_dir() {
            let in_ssh = home.join(".ssh").join(trimmed);
            if in_ssh.exists() {
                return in_ssh.to_string_lossy().to_string();
            }
            let in_dl = home.join("Downloads").join(trimmed);
            if in_dl.exists() {
                return in_dl.to_string_lossy().to_string();
            }
        }
    }
    trimmed.to_string()
}

fn parse_destination(dest: &str) -> Option<(Option<String>, String, Option<u16>)> {
    let clean = dest.trim().strip_prefix("ssh://").unwrap_or(dest.trim());
    let clean = clean.split('/').next().unwrap_or(clean);
    if clean.is_empty() {
        return None;
    }
    let (user, host_port) = match clean.rsplit_once('@') {
        Some((u, hp)) => (
            if u.is_empty() { None } else { Some(u.to_string()) },
            hp,
        ),
        None => (None, clean),
    };
    if host_port.is_empty() {
        return None;
    }
    let mut colons = host_port.match_indices(':');
    let (host, port) = match (colons.next(), colons.next()) {
        (Some((idx, _)), None) => {
            let h = &host_port[..idx];
            let p = host_port[idx + 1..].parse::<u16>().ok();
            if p.is_some() && !h.is_empty() {
                (h.trim_matches(['[', ']']).to_string(), p)
            } else {
                (host_port.trim_matches(['[', ']']).to_string(), None)
            }
        }
        _ => (host_port.trim_matches(['[', ']']).to_string(), None),
    };
    if host.is_empty() || host.starts_with('-') {
        return None;
    }
    Some((user, host, port))
}

/// Parse an SSH command string (e.g. `ssh -i ~/.ssh/key.pem -p 2222 ubuntu@1.2.3.4`)
/// and infer connection fields + whether key/PEM or password auth should be used.
pub fn parse_ssh_command(raw: &str) -> Option<ParsedSshCommand> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let chosen_line = trimmed
        .lines()
        .map(|l| l.trim().trim_start_matches(['$', '#']).trim())
        .find(|l| {
            !l.is_empty()
                && !l.starts_with("chmod ")
                && (l == &"ssh"
                    || l.starts_with("ssh ")
                    || l.contains(" ssh ")
                    || l.starts_with("sshpass ")
                    || l.starts_with("ssh://"))
        })
        .or_else(|| {
            trimmed
                .lines()
                .map(|l| l.trim().trim_start_matches(['$', '#']).trim())
                .find(|l| !l.is_empty())
        })?;

    let tokens = shell_tokenize(chosen_line);
    if tokens.is_empty() {
        return None;
    }

    let mut idx = 0usize;
    let mut password: Option<String> = None;

    while idx < tokens.len() {
        if tokens[idx] == "sudo" {
            idx += 1;
        } else if tokens[idx] == "sshpass" {
            idx += 1;
            while idx < tokens.len() && tokens[idx] != "ssh" {
                if tokens[idx] == "-p" && idx + 1 < tokens.len() {
                    password = Some(tokens[idx + 1].clone());
                    idx += 2;
                } else if let Some(pw) = tokens[idx].strip_prefix("-p") {
                    if !pw.is_empty() {
                        password = Some(pw.to_string());
                    }
                    idx += 1;
                } else if tokens[idx] == "-f" || tokens[idx] == "-e" {
                    idx += 1;
                } else {
                    break;
                }
            }
        } else {
            break;
        }
    }

    if idx < tokens.len() && (tokens[idx] == "ssh" || tokens[idx].ends_with("/ssh")) {
        idx += 1;
    }

    let mut key_path: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut username: Option<String> = None;
    let mut target: Option<String> = None;

    const SKIP_VALUE_FLAGS: &[&str] = &[
        "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-J", "-L", "-m", "-O", "-Q", "-R", "-S",
        "-W", "-w", "-B",
    ];

    while idx < tokens.len() {
        let tok = &tokens[idx];
        if tok == "-i" {
            if idx + 1 < tokens.len() {
                key_path = Some(resolve_key_path(&tokens[idx + 1]));
                idx += 2;
                continue;
            }
        } else if let Some(val) = tok.strip_prefix("-i") {
            if !val.is_empty() {
                key_path = Some(resolve_key_path(val));
                idx += 1;
                continue;
            }
        } else if tok == "-p" {
            if idx + 1 < tokens.len() {
                port = tokens[idx + 1].parse::<u16>().ok();
                idx += 2;
                continue;
            }
        } else if let Some(val) = tok.strip_prefix("-p") {
            if let Ok(p) = val.parse::<u16>() {
                port = Some(p);
                idx += 1;
                continue;
            }
        } else if tok == "-l" {
            if idx + 1 < tokens.len() {
                username = Some(tokens[idx + 1].clone());
                idx += 2;
                continue;
            }
        } else if let Some(val) = tok.strip_prefix("-l") {
            if !val.is_empty() {
                username = Some(val.to_string());
                idx += 1;
                continue;
            }
        } else if tok == "-o" {
            if idx + 1 < tokens.len() {
                let opt = &tokens[idx + 1];
                if let Some((k, v)) = opt.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("IdentityFile") {
                        key_path = Some(resolve_key_path(v));
                    } else if k.trim().eq_ignore_ascii_case("User") && username.is_none() {
                        username = Some(v.trim().to_string());
                    } else if k.trim().eq_ignore_ascii_case("Port") && port.is_none() {
                        port = v.trim().parse::<u16>().ok();
                    }
                }
                idx += 2;
                continue;
            }
        } else if SKIP_VALUE_FLAGS.contains(&tok.as_str()) {
            idx += 2;
            continue;
        } else if tok.starts_with('-') {
            idx += 1;
            continue;
        } else if target.is_none() {
            target = Some(tok.clone());
            idx += 1;
            continue;
        }
        idx += 1;
    }

    let dest = target?;
    let (dest_user, host, dest_port) = parse_destination(&dest)?;
    let final_user = username.or(dest_user).unwrap_or_default();
    let final_port = port.or(dest_port).unwrap_or(22);
    let auth_type = if key_path.is_some() {
        AuthType::Key
    } else {
        AuthType::Password
    };
    let suggested_label = if final_user.is_empty() {
        host.clone()
    } else {
        format!("{final_user}@{host}")
    };

    Some(ParsedSshCommand {
        host,
        port: final_port,
        username: final_user,
        auth_type,
        key_path,
        password,
        suggested_label,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ssh_command_extracts_pem_password_port_and_user() {
        let p1 = parse_ssh_command(
            "chmod 400 \"prod.pem\"\nssh -i \"~/.ssh/prod key.pem\" -p 2222 ubuntu@54.12.34.56",
        )
        .expect("should parse pem ssh command");
        assert_eq!(p1.host, "54.12.34.56");
        assert_eq!(p1.port, 2222);
        assert_eq!(p1.username, "ubuntu");
        assert_eq!(p1.auth_type, AuthType::Key);
        assert!(p1.key_path.as_deref().unwrap().ends_with("prod key.pem"));

        let p2 = parse_ssh_command("ssh -o StrictHostKeyChecking=no root@142.93.176.125")
            .expect("should parse password ssh command");
        assert_eq!(p2.host, "142.93.176.125");
        assert_eq!(p2.port, 22);
        assert_eq!(p2.username, "root");
        assert_eq!(p2.auth_type, AuthType::Password);
        assert_eq!(p2.key_path, None);

        let p3 = parse_ssh_command("sshpass -p 's3cr3t!' ssh -p2200 deploy@app.example.com")
            .expect("should parse sshpass");
        assert_eq!(p3.host, "app.example.com");
        assert_eq!(p3.port, 2200);
        assert_eq!(p3.username, "deploy");
        assert_eq!(p3.auth_type, AuthType::Password);
        assert_eq!(p3.password.as_deref(), Some("s3cr3t!"));

        let p4 = parse_ssh_command("ssh://admin@10.0.0.8:2220").expect("should parse ssh://");
        assert_eq!(p4.host, "10.0.0.8");
        assert_eq!(p4.port, 2220);
        assert_eq!(p4.username, "admin");
        assert_eq!(p4.auth_type, AuthType::Password);
    }
}
