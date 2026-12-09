use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RELEASES_API_URL: &str =
    "https://api.github.com/repos/AryaDeepanshu/ops-dock/releases/latest";
pub const RELEASES_PAGE_URL: &str = "https://github.com/AryaDeepanshu/ops-dock/releases";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateReleaseInfo {
    pub version: String,
    pub tag_name: String,
    pub notes: String,
    pub html_url: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub asset_size: u64,
    pub asset_sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallOutcome {
    Relaunching,
    DownloadedRevealInFinder { app_path: PathBuf },
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

pub fn parse_semver(v: &str) -> Option<(u64, u64, u64)> {
    let clean = v.trim().trim_start_matches(['v', 'V']);
    let core = clean.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    match (parse_semver(latest), parse_semver(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

fn score_macos_zip_asset(name: &str, target_arch: &str) -> Option<u8> {
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".zip") {
        return None;
    }
    let arch_match = match target_arch {
        "aarch64" => lower.contains("arm64") || lower.contains("aarch64"),
        "x86_64" => lower.contains("x86_64") || lower.contains("x64") || lower.contains("intel"),
        _ => false,
    };
    if arch_match {
        return Some(4);
    }
    if lower.contains("universal") {
        return Some(3);
    }
    if lower.contains("macos") || lower.contains("darwin") || lower.contains("osx") {
        return Some(2);
    }
    if lower.contains("opsdock") {
        return Some(1);
    }
    None
}

pub fn parse_github_release_json(
    json_str: &str,
    current_version: &str,
    target_arch: &str,
) -> Result<Option<UpdateReleaseInfo>, String> {
    let rel: GhRelease =
        serde_json::from_str(json_str).map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;
    if rel.draft || rel.prerelease {
        return Ok(None);
    }
    let version = rel
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    if !is_newer_version(&version, current_version) {
        return Ok(None);
    }

    let best_asset = rel
        .assets
        .into_iter()
        .filter_map(|a| score_macos_zip_asset(&a.name, target_arch).map(|score| (score, a)))
        .max_by_key(|(score, _)| *score)
        .map(|(_, a)| a);

    let (asset_name, asset_url, asset_size, asset_sha256) = match best_asset {
        Some(a) => {
            let sha = a
                .digest
                .as_deref()
                .and_then(|d| d.strip_prefix("sha256:"))
                .map(|s| s.to_ascii_lowercase());
            (Some(a.name), Some(a.browser_download_url), a.size, sha)
        }
        None => (None, None, 0, None),
    };

    let notes = rel
        .body
        .filter(|s| !s.trim().is_empty())
        .or(rel.name)
        .unwrap_or_else(|| format!("OpsDock v{version} is ready to install."));

    Ok(Some(UpdateReleaseInfo {
        version,
        tag_name: rel.tag_name,
        notes,
        html_url: rel
            .html_url
            .unwrap_or_else(|| RELEASES_PAGE_URL.to_string()),
        asset_name,
        asset_url,
        asset_size,
        asset_sha256,
    }))
}

pub fn check_for_updates() -> Result<Option<UpdateReleaseInfo>, String> {
    let ua = format!("OpsDock/{CURRENT_VERSION}");
    let out = Command::new("/usr/bin/curl")
        .args([
            "-fsSL",
            "--connect-timeout",
            "8",
            "--max-time",
            "15",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "X-GitHub-Api-Version: 2022-11-28",
            "-H",
            &format!("User-Agent: {ua}"),
            RELEASES_API_URL,
        ])
        .output()
        .map_err(|e| format!("Failed to invoke curl: {e}"))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("Update check failed: {}", stderr.trim()));
    }

    let body = String::from_utf8_lossy(&out.stdout);
    parse_github_release_json(&body, CURRENT_VERSION, std::env::consts::ARCH)
}

pub fn current_app_bundle_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let macos_dir = exe.parent()?;
    if macos_dir.file_name()?.to_str()? != "MacOS" {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name()?.to_str()? != "Contents" {
        return None;
    }
    let app_dir = contents_dir.parent()?;
    if app_dir.extension()?.to_str()? == "app" {
        Some(app_dir.to_path_buf())
    } else {
        None
    }
}

fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".opsdock-write-probe-{}", std::process::id()));
    match fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn find_extracted_app(dir: &Path, depth: usize) -> Option<PathBuf> {
    let direct = dir.join("OpsDock.app");
    if direct.is_dir() {
        return Some(direct);
    }
    if depth == 0 {
        return None;
    }
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if p.extension().and_then(|s| s.to_str()) == Some("app") {
                return Some(p);
            }
            if let Some(found) = find_extracted_app(&p, depth - 1) {
                return Some(found);
            }
        }
    }
    None
}

fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("Failed to open archive: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Failed reading archive for verification: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

fn validate_app_bundle(app_path: &Path) -> Result<(), String> {
    let info_plist = app_path.join("Contents/Info.plist");
    let plist_text = fs::read_to_string(&info_plist)
        .map_err(|_| "Downloaded bundle is missing Contents/Info.plist".to_string())?;
    if !plist_text.contains("com.opsdock.app") {
        return Err("Downloaded bundle identifier mismatch (expected com.opsdock.app)".to_string());
    }
    let bin = app_path.join("Contents/MacOS/OpsDock");
    if !bin.is_file() {
        return Err("Downloaded bundle is missing OpsDock executable".to_string());
    }
    Ok(())
}

pub fn download_and_install_update(info: &UpdateReleaseInfo) -> Result<InstallOutcome, String> {
    let url = info
        .asset_url
        .as_deref()
        .ok_or_else(|| "No macOS .zip update asset attached to this release.".to_string())?;
    if !url.starts_with("https://") {
        return Err("Refusing non-HTTPS update URL.".to_string());
    }

    let work_dir = std::env::temp_dir().join(format!(
        "opsdock-update-{}-{}",
        info.version,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir)
        .map_err(|e| format!("Failed to create temporary update directory: {e}"))?;

    let zip_path = work_dir.join("OpsDock-update.zip");
    let extract_dir = work_dir.join("extracted");
    fs::create_dir_all(&extract_dir)
        .map_err(|e| format!("Failed to create extract directory: {e}"))?;

    let ua = format!("OpsDock/{CURRENT_VERSION}");
    let dl = Command::new("/usr/bin/curl")
        .args([
            "-fsSL",
            "--connect-timeout",
            "10",
            "--max-time",
            "300",
            "-H",
            &format!("User-Agent: {ua}"),
            "-o",
        ])
        .arg(&zip_path)
        .arg(url)
        .output()
        .map_err(|e| format!("Failed to run curl download: {e}"))?;

    if !dl.status.success() {
        let _ = fs::remove_dir_all(&work_dir);
        return Err(format!(
            "Failed to download update: {}",
            String::from_utf8_lossy(&dl.stderr).trim()
        ));
    }

    if let Some(expected_sha) = &info.asset_sha256 {
        let actual_sha = compute_file_sha256(&zip_path)?;
        if &actual_sha != expected_sha {
            let _ = fs::remove_dir_all(&work_dir);
            return Err(format!(
                "Update checksum verification failed (expected {expected_sha}, got {actual_sha})"
            ));
        }
    }

    let extract = Command::new("/usr/bin/ditto")
        .args(["-xk"])
        .arg(&zip_path)
        .arg(&extract_dir)
        .output()
        .map_err(|e| format!("Failed to extract update archive: {e}"))?;
    if !extract.status.success() {
        let _ = fs::remove_dir_all(&work_dir);
        return Err(format!(
            "Archive extraction failed: {}",
            String::from_utf8_lossy(&extract.stderr).trim()
        ));
    }

    let new_app = find_extracted_app(&extract_dir, 2).ok_or_else(|| {
        let _ = fs::remove_dir_all(&work_dir);
        "No .app bundle found inside downloaded archive".to_string()
    })?;
    validate_app_bundle(&new_app)?;

    let _ = Command::new("/usr/bin/xattr").args(["-cr"]).arg(&new_app).output();

    if let Some(current_app) = current_app_bundle_path() {
        if let Some(parent) = current_app.parent() {
            if is_dir_writable(parent) {
                let script_path = work_dir.join("apply-update.sh");
                let backup_app = parent.join(format!("OpsDock.app.bak.{}", std::process::id()));
                let pid = std::process::id();

                let script = format!(
                    r#"#!/bin/sh
set -eu
PID={pid}
CURRENT_APP={current}
NEW_APP={new}
BACKUP_APP={backup}
WORK_DIR={work}

i=0
while kill -0 "$PID" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -gt 100 ]; then
        break
    fi
    sleep 0.15
done

if [ -e "$BACKUP_APP" ]; then
    rm -rf "$BACKUP_APP"
fi

mv "$CURRENT_APP" "$BACKUP_APP"
if mv "$NEW_APP" "$CURRENT_APP"; then
    rm -rf "$BACKUP_APP"
    rm -rf "$WORK_DIR"
    open -n "$CURRENT_APP"
else
    mv "$BACKUP_APP" "$CURRENT_APP"
fi
"#,
                    pid = pid,
                    current = shell_quote(&current_app.to_string_lossy()),
                    new = shell_quote(&new_app.to_string_lossy()),
                    backup = shell_quote(&backup_app.to_string_lossy()),
                    work = shell_quote(&work_dir.to_string_lossy()),
                );

                fs::write(&script_path, script)
                    .map_err(|e| format!("Failed writing updater helper script: {e}"))?;

                Command::new("/bin/sh")
                    .arg(&script_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| format!("Failed launching updater helper: {e}"))?;

                return Ok(InstallOutcome::Relaunching);
            }
        }
    }

    // Fallback when running from `cargo run` or a read-only mount (e.g. DMG / non-writable folder):
    // copy OpsDock.app into ~/Downloads/OpsDock-<ver>/OpsDock.app and reveal it in Finder.
    let downloads = dirs::download_dir().unwrap_or_else(std::env::temp_dir);
    let dest_dir = downloads.join(format!("OpsDock-{}", info.version));
    let _ = fs::remove_dir_all(&dest_dir);
    fs::create_dir_all(&dest_dir)
        .map_err(|e| format!("Failed creating Downloads folder: {e}"))?;
    let dest_app = dest_dir.join("OpsDock.app");
    let cp = Command::new("/usr/bin/ditto")
        .arg(&new_app)
        .arg(&dest_app)
        .output()
        .map_err(|e| format!("Failed copying OpsDock.app to Downloads: {e}"))?;
    let _ = fs::remove_dir_all(&work_dir);
    if !cp.status.success() {
        return Err("Failed moving downloaded OpsDock.app to Downloads".to_string());
    }
    let _ = Command::new("/usr/bin/open").args(["-R"]).arg(&dest_app).spawn();
    Ok(InstallOutcome::DownloadedRevealInFinder { app_path: dest_app })
}

pub fn open_url_in_browser(url: &str) {
    if url.starts_with("https://") || url.starts_with("http://") {
        let _ = Command::new("/usr/bin/open").arg(url).spawn();
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_and_github_release_selection() {
        assert!(is_newer_version("0.2.1", "0.2.0"));
        assert!(is_newer_version("v1.0.0", "0.9.9"));
        assert!(!is_newer_version("0.2.0", "0.2.0"));
        assert!(!is_newer_version("0.1.9", "0.2.0"));

        let sample = r#"{
            "tag_name": "v0.3.0",
            "name": "OpsDock v0.3.0",
            "body": "- Added fast terminal search\n- Added auto-updater",
            "html_url": "https://github.com/AryaDeepanshu/ops-dock/releases/tag/v0.3.0",
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": "OpsDock-0.3.0-macos-universal.zip",
                    "browser_download_url": "https://github.com/AryaDeepanshu/ops-dock/releases/download/v0.3.0/OpsDock-0.3.0-macos-universal.zip",
                    "size": 5242880,
                    "digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                },
                {
                    "name": "OpsDock-0.3.0-macos-arm64.zip",
                    "browser_download_url": "https://github.com/AryaDeepanshu/ops-dock/releases/download/v0.3.0/OpsDock-0.3.0-macos-arm64.zip",
                    "size": 4194304
                }
            ]
        }"#;

        let info = parse_github_release_json(sample, "0.2.0", "aarch64")
            .unwrap()
            .expect("should find update");
        assert_eq!(info.version, "0.3.0");
        assert_eq!(info.asset_name.as_deref(), Some("OpsDock-0.3.0-macos-arm64.zip"));

        let intel_info = parse_github_release_json(sample, "0.2.0", "x86_64")
            .unwrap()
            .expect("should fall back to universal on intel");
        assert_eq!(
            intel_info.asset_name.as_deref(),
            Some("OpsDock-0.3.0-macos-universal.zip")
        );
        assert_eq!(
            intel_info.asset_sha256.as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );

        assert_eq!(parse_github_release_json(sample, "0.3.0", "aarch64").unwrap(), None);
    }
}
