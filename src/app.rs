use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Local, TimeZone, Utc};
use slint::{ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::db::VaultDb;
use crate::importer::{default_migration_file, import_electron_dump, ImportSummary};
use crate::models::{
    parse_ssh_command, AuthType, CommandItem, ExecContext, FileEntry, MappingStep, Project,
    Server, ServerInput, SftpMapping, TransferProgress,
};
use crate::sftp::{
    exec_local_script, join_posix, list_local_dir, normalize_posix_path, parent_posix, SftpManager,
};
use crate::ssh::{HostKeyPrompt, PromptHostKeyFn, SshEvent, SshManager};
use crate::terminal::{key_event_to_bytes, TermConnState, TerminalFont, TerminalTabState};
use crate::updater::{
    check_for_updates, download_and_install_update, open_url_in_browser, InstallOutcome,
    UpdateReleaseInfo, CURRENT_VERSION, RELEASES_PAGE_URL,
};
use crate::{
    AppWindow, CommandRow, FileEntryData, MappingStepRow, ServerData, TabData,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortMode {
    NameAsc,
    NameDesc,
    DateDesc,
    DateAsc,
}

impl SortMode {
    fn from_idx(idx: i32) -> Self {
        match idx {
            1 => SortMode::NameDesc,
            2 => SortMode::DateDesc,
            3 => SortMode::DateAsc,
            _ => SortMode::NameAsc,
        }
    }
}

enum PendingConfirm {
    DeleteProject(String),
    DeleteServer(String),
    DeleteCommand(String),
    DeleteMapping(String),
    DeleteMappingStep(String),
    DeleteLocal(Vec<String>),
    DeleteRemote(Vec<(String, bool)>),
}

enum PendingPrompt {
    NewLocalFolder,
    NewRemoteFolder,
    RenameLocal(String),
    RenameRemote(String),
}

fn parse_hex_color(hex: &str) -> slint::Color {
    let h = hex.trim().trim_start_matches('#');
    if h.len() == 6 {
        if let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&h[0..2], 16),
            u8::from_str_radix(&h[2..4], 16),
            u8::from_str_radix(&h[4..6], 16),
        ) {
            return slint::Color::from_rgb_u8(r, g, b);
        }
    }
    slint::Color::from_rgb_u8(0x47, 0x55, 0x69)
}

#[cfg(target_os = "macos")]
thread_local! {
    static MACOS_PHYS_MODS: std::cell::Cell<(bool, bool, bool, bool)> =
        const { std::cell::Cell::new((false, false, false, false)) };
}

#[cfg(target_os = "macos")]
fn set_macos_dock_icon() {
    use objc2::{AnyThread, MainThreadMarker};
    use objc2_app_kit::{NSApplication, NSImage};
    use objc2_foundation::NSData;

    const LOGO_PNG: &[u8] = include_bytes!("../ui/icons/app-logo.png");
    if let Some(mtm) = MainThreadMarker::new() {
        let data = NSData::with_bytes(LOGO_PNG);
        if let Some(image) = NSImage::initWithData(NSImage::alloc(), &data) {
            let app = NSApplication::sharedApplication(mtm);
            unsafe {
                app.setApplicationIconImage(Some(&image));
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn sync_macos_active_mods() {
    use objc2::MainThreadMarker;
    use objc2_app_kit::NSApplication;
    if let Some(mtm) = MainThreadMarker::new() {
        if !NSApplication::sharedApplication(mtm).isActive() {
            MACOS_PHYS_MODS.set((false, false, false, false));
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn sync_macos_active_mods() {}

/// Syncs Slint's internal modifier state when external macOS utilities (Maccy, Raycast, Alfred, etc.)
/// inject synthetic CGEvent KeyDown events (e.g. Cmd+V) without a preceding FlagsChanged event.
#[cfg(target_os = "macos")]
fn install_macos_synthetic_modifier_monitor(ui_weak: slint::Weak<AppWindow>) {
    use block2::RcBlock;
    use objc2_app_kit::{NSEvent, NSEventMask, NSEventModifierFlags, NSEventType};
    use slint::platform::{Key, WindowEvent};
    use std::ptr::NonNull;

    let block = RcBlock::new(move |ev_ptr: NonNull<NSEvent>| -> *mut NSEvent {
        let ev = unsafe { ev_ptr.as_ref() };
        let flags = ev.modifierFlags();
        let cur = (
            flags.contains(NSEventModifierFlags::Command),
            flags.contains(NSEventModifierFlags::Control),
            flags.contains(NSEventModifierFlags::Option),
            flags.contains(NSEventModifierFlags::Shift),
        );
        let ty = ev.r#type();
        if ty == NSEventType::FlagsChanged {
            MACOS_PHYS_MODS.set(cur);
        } else if ty == NSEventType::KeyDown {
            let phys = MACOS_PHYS_MODS.get();
            if let Some(win) = ui_weak.upgrade() {
                // On macOS, Slint maps physical Command -> Key::Control and physical Control -> Key::Meta.
                let mappings = [
                    (cur.0 && !phys.0, Key::Control, 0usize),
                    (cur.1 && !phys.1, Key::Meta, 1usize),
                    (cur.2 && !phys.2, Key::Alt, 2usize),
                    (cur.3 && !phys.3, Key::Shift, 3usize),
                ];
                let mut injected: Vec<(Key, usize)> = Vec::new();
                for (needed, slint_key, idx) in mappings {
                    if needed {
                        win.window().dispatch_event(WindowEvent::KeyPressed {
                            text: slint_key.into(),
                        });
                        injected.push((slint_key, idx));
                    }
                }
                if !injected.is_empty() {
                    let weak_rel = ui_weak.clone();
                    Timer::single_shot(Duration::from_millis(30), move || {
                        let Some(w) = weak_rel.upgrade() else { return };
                        let p = MACOS_PHYS_MODS.get();
                        let flags_now = [p.0, p.1, p.2, p.3];
                        for (slint_key, idx) in injected {
                            if !flags_now[idx] {
                                w.window().dispatch_event(WindowEvent::KeyReleased {
                                    text: slint_key.into(),
                                });
                            }
                        }
                    });
                }
            }
        }
        ev_ptr.as_ptr()
    });

    let mask = NSEventMask::FlagsChanged | NSEventMask::KeyDown;
    let monitor = unsafe { NSEvent::addLocalMonitorForEventsMatchingMask_handler(mask, &block) };
    std::mem::forget(monitor);
    std::mem::forget(block);
}

#[cfg(not(target_os = "macos"))]
fn install_macos_synthetic_modifier_monitor(_ui_weak: slint::Weak<AppWindow>) {}

#[cfg(not(target_os = "macos"))]
fn set_macos_dock_icon() {}

enum CmdFormMode {
    AddGroup,
    AddStep { parent_id: String },
    Edit { id: String, is_group: bool },
}

enum MstepFormMode {
    AddGroup,
    AddStep { parent_id: String },
    Edit { id: String, is_group: bool },
}

struct SftpTabState {
    status: i32, // 0=connecting, 1=connected, 2=error
    error: String,
    local_path: String,
    local_all: Vec<FileEntry>,
    local_selected: HashSet<String>,
    local_search: String,
    local_sort: SortMode,
    local_loading: bool,
    local_error: String,

    remote_path: String,
    remote_all: Vec<FileEntry>,
    remote_selected: HashSet<String>,
    remote_search: String,
    remote_sort: SortMode,
    remote_loading: bool,
    remote_error: String,

    mappings: Vec<SftpMapping>,
    active_mapping_id: Option<String>,
    mapping_steps: Vec<MappingStep>,
    collapsed_mstep_groups: HashSet<String>,
    running_msteps: HashSet<String>,

    transferring: bool,
    active_transfer_id: Option<String>,
    progress_label: String,
    progress_stats: String,
    progress_ratio: f32,
    logs: Vec<String>,
}

impl SftpTabState {
    fn new() -> Self {
        let home = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("/"))
            .to_string_lossy()
            .to_string();
        Self {
            status: 0,
            error: String::new(),
            local_path: home,
            local_all: Vec::new(),
            local_selected: HashSet::new(),
            local_search: String::new(),
            local_sort: SortMode::NameAsc,
            local_loading: false,
            local_error: String::new(),
            remote_path: "/".to_string(),
            remote_all: Vec::new(),
            remote_selected: HashSet::new(),
            remote_search: String::new(),
            remote_sort: SortMode::NameAsc,
            remote_loading: false,
            remote_error: String::new(),
            mappings: Vec::new(),
            active_mapping_id: None,
            mapping_steps: Vec::new(),
            collapsed_mstep_groups: HashSet::new(),
            running_msteps: HashSet::new(),
            transferring: false,
            active_transfer_id: None,
            progress_label: String::new(),
            progress_stats: String::new(),
            progress_ratio: 0.0,
            logs: Vec::new(),
        }
    }

    fn push_log(&mut self, msg: String) {
        self.logs.push(msg);
        if self.logs.len() > 60 {
            let drain = self.logs.len() - 60;
            self.logs.drain(0..drain);
        }
    }
}

enum AsyncEvent {
    UnlockDone(Result<(), String>),
    ImportDone(Result<ImportSummary, String>),
    MappingStepLog {
        server_id: String,
        log: String,
    },
    MappingStepDone {
        server_id: String,
        step_id: String,
        logs: Vec<String>,
    },
    SftpConnected {
        server_id: String,
        result: Result<String, String>,
    },
    LocalListed {
        server_id: String,
        path: String,
        result: Result<Vec<FileEntry>, String>,
    },
    RemoteListed {
        server_id: String,
        path: String,
        result: Result<Vec<FileEntry>, String>,
    },
    LocalOpDone {
        server_id: String,
        path: String,
        log: String,
    },
    RemoteOpDone {
        server_id: String,
        path: String,
        log: String,
    },
    TransferProgress {
        server_id: String,
        progress: TransferProgress,
    },
    TransferDone {
        server_id: String,
        is_upload: bool,
        refresh_path: String,
        result: Result<(usize, bool), String>,
    },
    UpdateChecked {
        manual: bool,
        result: Result<Option<UpdateReleaseInfo>, String>,
    },
    UpdateInstallDone(Result<InstallOutcome, String>),
}

pub struct AppController {
    ui: slint::Weak<AppWindow>,
    db: VaultDb,
    rt: Arc<Runtime>,
    ssh: SshManager,
    sftp: SftpManager,
    ssh_event_tx: mpsc::UnboundedSender<SshEvent>,
    async_tx: mpsc::UnboundedSender<AsyncEvent>,

    term_font: TerminalFont,
    term_scale: f32,
    term_px_w: f32,
    term_px_h: f32,
    term_pointer_pressed: bool,
    term_drag_pos: (f32, f32),
    term_autoscroll_accum: f32,
    term_last_click: Option<(std::time::Instant, (usize, u16), u8)>,

    projects: Vec<Project>,
    servers: Vec<Server>,
    collapsed_projects: HashSet<String>,
    server_search: String,

    open_tabs: Vec<TerminalTabState>,
    active_tab_id: Option<String>,
    active_panel: String,

    commands: HashMap<String, Vec<CommandItem>>,
    collapsed_cmd_groups: HashSet<String>,
    cmd_form_mode: Option<CmdFormMode>,

    sftp_tabs: HashMap<String, SftpTabState>,
    mstep_form_mode: Option<MstepFormMode>,
    editing_mapping_id: Option<String>,

    editing_server_id: Option<String>,
    pending_confirm: Option<PendingConfirm>,
    pending_prompt: Option<PendingPrompt>,
    pending_hostkey_tx: Option<oneshot::Sender<bool>>,
    latest_update: Option<UpdateReleaseInfo>,
    last_auto_label: Option<String>,
}

impl AppController {
    pub fn start() -> Result<(), String> {
        let db = VaultDb::open_default()?;
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .map_err(|e| format!("Failed to create Tokio runtime: {e}"))?,
        );

        let ui = AppWindow::new().map_err(|e| format!("Failed to create Slint window: {e}"))?;
        set_macos_dock_icon();
        let ui_weak = ui.as_weak();
        install_macos_synthetic_modifier_monitor(ui_weak.clone());

        let (ssh_event_tx, mut ssh_event_rx) = mpsc::unbounded_channel::<SshEvent>();
        let (async_tx, mut async_rx) = mpsc::unbounded_channel::<AsyncEvent>();

        // Use an unbounded channel to deliver hostkey prompts + responders cleanly to the UI thread
        let (hk_tx, mut hk_rx) = mpsc::unbounded_channel::<(HostKeyPrompt, oneshot::Sender<bool>)>();
        let prompt_host_key: PromptHostKeyFn = Arc::new(move |prompt, responder| {
            let _ = hk_tx.send((prompt, responder));
        });

        let ssh = SshManager::new(db.clone(), prompt_host_key.clone());
        let sftp = SftpManager::new(db.clone(), prompt_host_key);

        let first_run = db.is_first_run().unwrap_or(true);
        ui.set_is_first_run(first_run);
        ui.set_is_unlocked(false);
        ui.set_vault_path_label(format!("Vault: {}", db.db_path().display()).into());
        ui.set_update_current_version(CURRENT_VERSION.into());
        ui.set_unlock_focus_tick(1);
        {
            let weak_focus = ui_weak.clone();
            Timer::single_shot(Duration::from_millis(50), move || {
                set_macos_dock_icon();
                if let Some(win) = weak_focus.upgrade() {
                    if !win.get_is_unlocked() {
                        win.set_unlock_focus_tick(win.get_unlock_focus_tick() + 1);
                    }
                }
            });
        }

        let ctrl = Rc::new(RefCell::new(AppController {
            ui: ui_weak.clone(),
            db,
            rt: rt.clone(),
            ssh,
            sftp,
            ssh_event_tx,
            async_tx,
            term_font: TerminalFont::load(26.0), // 13pt @ 2x Retina sharpness
            term_scale: 2.0,
            term_px_w: 880.0,
            term_px_h: 560.0,
            term_pointer_pressed: false,
            term_drag_pos: (0.0, 0.0),
            term_autoscroll_accum: 0.0,
            term_last_click: None,
            projects: Vec::new(),
            servers: Vec::new(),
            collapsed_projects: HashSet::new(),
            server_search: String::new(),
            open_tabs: Vec::new(),
            active_tab_id: None,
            active_panel: "terminal".to_string(),
            commands: HashMap::new(),
            collapsed_cmd_groups: HashSet::new(),
            cmd_form_mode: None,
            sftp_tabs: HashMap::new(),
            mstep_form_mode: None,
            editing_mapping_id: None,
            editing_server_id: None,
            pending_confirm: None,
            pending_prompt: None,
            pending_hostkey_tx: None,
            latest_update: None,
            last_auto_label: None,
        }));

        // Background startup check against GitHub Releases (non-blocking, silent if offline)
        {
            let tx = ctrl.borrow().async_tx.clone();
            rt.spawn(async move {
                let res = tokio::task::spawn_blocking(check_for_updates)
                    .await
                    .unwrap_or_else(|e| Err(format!("Update check task failed: {e}")));
                let _ = tx.send(AsyncEvent::UpdateChecked {
                    manual: false,
                    result: res,
                });
            });
        }

        // Periodic UI pump for SSH/SFTP/HostKey events (16ms = 60fps)
        let ctrl_pump = ctrl.clone();
        let pump_timer = Timer::default();
        pump_timer.start(TimerMode::Repeated, Duration::from_millis(16), move || {
            sync_macos_active_mods();
            let mut c = ctrl_pump.borrow_mut();
            let mut processed_ssh = false;

            while let Ok((prompt, responder)) = hk_rx.try_recv() {
                c.pending_hostkey_tx = Some(responder);
                if let Some(win) = c.ui.upgrade() {
                    win.set_hk_host_port(format!("{}:{}", prompt.host, prompt.port).into());
                    win.set_hk_stored_fp(prompt.stored_fingerprint.into());
                    win.set_hk_received_fp(prompt.received_fingerprint.into());
                    win.set_show_hostkey_modal(true);
                }
            }

            while let Ok(ev) = ssh_event_rx.try_recv() {
                processed_ssh = true;
                c.handle_ssh_event(ev);
            }

            while let Ok(ev) = async_rx.try_recv() {
                c.handle_async_event(ev);
            }

            if c.term_pointer_pressed {
                c.step_term_drag_autoscroll();
            }

            if processed_ssh {
                c.refresh_active_terminal_ui();
            }
        });

        Self::wire_callbacks(&ui, &ctrl);

        ui.run().map_err(|e| format!("Slint event loop error: {e}"))?;
        // Ensure all SSH/SFTP sessions and vault key are cleaned up on exit
        let c = ctrl.borrow();
        let ssh = c.ssh.clone();
        let sftp = c.sftp.clone();
        c.db.lock();
        rt.block_on(async move {
            ssh.disconnect_all().await;
            sftp.disconnect_all().await;
        });
        Ok(())
    }

    fn wire_callbacks(ui: &AppWindow, ctrl: &Rc<RefCell<AppController>>) {
        // ── Software Updates ──
        {
            let ctrl = ctrl.clone();
            ui.on_open_update_modal(move || {
                let c = ctrl.borrow();
                if let Some(win) = c.ui.upgrade() {
                    win.set_update_error("".into());
                    if c.latest_update.is_none() && !win.get_update_checking() {
                        win.set_update_status_msg("Checking GitHub Releases...".into());
                        win.set_update_checking(true);
                        let tx = c.async_tx.clone();
                        c.rt.spawn(async move {
                            let res = tokio::task::spawn_blocking(check_for_updates)
                                .await
                                .unwrap_or_else(|e| Err(format!("Update check task failed: {e}")));
                            let _ = tx.send(AsyncEvent::UpdateChecked {
                                manual: true,
                                result: res,
                            });
                        });
                    }
                    win.set_show_update_modal(true);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_check_updates_now(move || {
                let c = ctrl.borrow();
                if let Some(win) = c.ui.upgrade() {
                    if win.get_update_checking() || win.get_update_installing() {
                        return;
                    }
                    win.set_update_error("".into());
                    win.set_update_status_msg("Checking GitHub Releases...".into());
                    win.set_update_checking(true);
                    let tx = c.async_tx.clone();
                    c.rt.spawn(async move {
                        let res = tokio::task::spawn_blocking(check_for_updates)
                            .await
                            .unwrap_or_else(|e| Err(format!("Update check task failed: {e}")));
                        let _ = tx.send(AsyncEvent::UpdateChecked {
                            manual: true,
                            result: res,
                        });
                    });
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_install_update_now(move || {
                let c = ctrl.borrow();
                let Some(info) = c.latest_update.clone() else { return };
                if let Some(win) = c.ui.upgrade() {
                    if win.get_update_installing() {
                        return;
                    }
                    win.set_update_error("".into());
                    win.set_update_status_msg(
                        format!("Downloading OpsDock v{}...", info.version).into(),
                    );
                    win.set_update_installing(true);
                    let tx = c.async_tx.clone();
                    c.rt.spawn(async move {
                        let res = tokio::task::spawn_blocking(move || download_and_install_update(&info))
                            .await
                            .unwrap_or_else(|e| Err(format!("Update installer task failed: {e}")));
                        let _ = tx.send(AsyncEvent::UpdateInstallDone(res));
                    });
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_open_release_page(move || {
                let c = ctrl.borrow();
                let url = c
                    .latest_update
                    .as_ref()
                    .map(|u| u.html_url.as_str())
                    .unwrap_or(RELEASES_PAGE_URL);
                open_url_in_browser(url);
            });
        }

        // ── Auth ──
        {
            let ctrl = ctrl.clone();
            ui.on_unlock_submit(move || {
                let (win, db, rt, tx) = {
                    let c = ctrl.borrow();
                    let Some(win) = c.ui.upgrade() else { return };
                    (win, c.db.clone(), c.rt.clone(), c.async_tx.clone())
                };
                let pw = win.get_unlock_password().to_string();
                let confirm = win.get_unlock_confirm().to_string();
                let first_run = win.get_is_first_run();

                if pw.is_empty() {
                    win.set_unlock_error("Password is required".into());
                    return;
                }
                if first_run && pw != confirm {
                    win.set_unlock_error("Passwords do not match".into());
                    return;
                }
                win.set_unlock_error("".into());
                win.set_unlock_busy(true);

                rt.spawn(async move {
                    let res = match tokio::task::spawn_blocking(move || db.unlock(&pw)).await {
                        Ok(r) => r,
                        Err(e) => Err(format!("Unlock task failed: {e}")),
                    };
                    let _ = tx.send(AsyncEvent::UnlockDone(res));
                });
            });
        }

        {
            let ctrl = ctrl.clone();
            ui.on_lock_vault(move || {
                let mut c = ctrl.borrow_mut();
                c.db.lock();
                let ssh = c.ssh.clone();
                let sftp = c.sftp.clone();
                c.rt.spawn(async move {
                    ssh.disconnect_all().await;
                    sftp.disconnect_all().await;
                });
                c.open_tabs.clear();
                c.active_tab_id = None;
                c.sftp_tabs.clear();
                c.commands.clear();
                c.projects.clear();
                c.servers.clear();
                if let Some(win) = c.ui.upgrade() {
                    win.set_open_tabs(ModelRc::new(VecModel::default()));
                    win.set_active_tab_id("".into());
                    win.set_unlock_password("".into());
                    win.set_unlock_error("".into());
                    win.set_hover_tip_visible(false);
                    win.set_is_unlocked(false);
                    let weak_focus = win.as_weak();
                    Timer::single_shot(Duration::from_millis(50), move || {
                        if let Some(w) = weak_focus.upgrade() {
                            if !w.get_is_unlocked() {
                                w.set_unlock_focus_tick(w.get_unlock_focus_tick() + 1);
                            }
                        }
                    });
                }
            });
        }

        // ── Host Key Mismatch Modal ──
        {
            let ctrl = ctrl.clone();
            ui.on_hk_trust(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(tx) = c.pending_hostkey_tx.take() {
                    let _ = tx.send(true);
                }
                if let Some(win) = c.ui.upgrade() {
                    win.set_show_hostkey_modal(false);
                    win.set_term_focus_tick(win.get_term_focus_tick() + 1);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_hk_reject(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(tx) = c.pending_hostkey_tx.take() {
                    let _ = tx.send(false);
                }
                if let Some(win) = c.ui.upgrade() {
                    win.set_show_hostkey_modal(false);
                    win.set_term_focus_tick(win.get_term_focus_tick() + 1);
                }
            });
        }

        // ── Sidebar / Projects / Servers ──
        {
            let ctrl = ctrl.clone();
            ui.on_server_search_changed(move |q| {
                let mut c = ctrl.borrow_mut();
                c.server_search = q.to_string();
                c.sync_sidebar_ui();
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_toggle_project_collapse(move |id| {
                let mut c = ctrl.borrow_mut();
                let id = id.to_string();
                if !c.collapsed_projects.remove(&id) {
                    c.collapsed_projects.insert(id);
                }
                c.sync_sidebar_ui();
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_open_add_project(move || {
                let c = ctrl.borrow();
                if let Some(win) = c.ui.upgrade() {
                    win.set_new_project_name("".into());
                    win.set_new_project_color_idx(0);
                    win.set_project_modal_error("".into());
                    win.set_show_project_modal(true);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_create_project(move || {
                let mut c = ctrl.borrow_mut();
                let Some(win) = c.ui.upgrade() else { return };
                let name = win.get_new_project_name().to_string();
                if name.trim().is_empty() {
                    win.set_project_modal_error("Project name is required.".into());
                    return;
                }
                let colors = [
                    "#3b82f6", "#10b981", "#8b5cf6", "#f59e0b",
                    "#ef4444", "#06b6d4", "#f97316", "#ec4899",
                ];
                let idx = (win.get_new_project_color_idx() as usize).min(colors.len() - 1);
                match c.db.create_project(name.trim(), colors[idx]) {
                    Ok(_) => {
                        win.set_new_project_name("".into());
                        win.set_project_modal_error("".into());
                        win.set_show_project_modal(false);
                        c.reload_sidebar();
                    }
                    Err(e) => {
                        win.set_project_modal_error(format!("{e}").into());
                    }
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_delete_project(move |id| {
                let mut c = ctrl.borrow_mut();
                c.show_confirm(
                    "Delete Project",
                    "Delete this project? Servers in it will become ungrouped.",
                    "Delete",
                    PendingConfirm::DeleteProject(id.to_string()),
                );
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_open_add_server(move || {
                let mut c = ctrl.borrow_mut();
                c.open_server_modal(None);
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_open_edit_server(move |id| {
                let mut c = ctrl.borrow_mut();
                c.open_server_modal(Some(id.to_string()));
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_delete_server(move |id| {
                let mut c = ctrl.borrow_mut();
                c.show_confirm(
                    "Delete Server",
                    "Delete this server and its saved playbooks?",
                    "Delete",
                    PendingConfirm::DeleteServer(id.to_string()),
                );
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_copy_server_host(move |id| {
                let c = ctrl.borrow();
                if let Some(srv) = c.servers.iter().find(|s| s.id == id.as_str()) {
                    let host = srv.host.clone();
                    if let Ok(mut cb) = arboard::Clipboard::new() {
                        let _ = cb.set_text(host);
                    }
                    if let Some(win) = c.ui.upgrade() {
                        win.set_copied_server_id(id);
                    }
                    let ui_w = c.ui.clone();
                    let t = Timer::default();
                    t.start(TimerMode::SingleShot, Duration::from_millis(1200), move || {
                        if let Some(win) = ui_w.upgrade() {
                            win.set_copied_server_id("".into());
                        }
                    });
                    std::mem::forget(t);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_select_server(move |id| {
                let mut c = ctrl.borrow_mut();
                c.open_server_tab(&id);
            });
        }

        // ── Server Modal ──
        {
            let ctrl = ctrl.clone();
            ui.on_sf_ssh_command_edited(move |raw| {
                let mut c = ctrl.borrow_mut();
                let Some(win) = c.ui.upgrade() else { return };
                if raw.trim().is_empty() {
                    win.set_sf_ssh_hint("".into());
                    return;
                }
                if let Some(parsed) = parse_ssh_command(&raw) {
                    let cur_label = win.get_sf_label().to_string();
                    if !win.get_server_form_is_edit()
                        && (cur_label.trim().is_empty()
                            || c.last_auto_label.as_deref() == Some(cur_label.as_str()))
                    {
                        win.set_sf_label(parsed.suggested_label.clone().into());
                        c.last_auto_label = Some(parsed.suggested_label.clone());
                    }
                    win.set_sf_host(parsed.host.clone().into());
                    win.set_sf_port(parsed.port.to_string().into());
                    if !parsed.username.is_empty() {
                        win.set_sf_username(parsed.username.clone().into());
                    }
                    match parsed.auth_type {
                        AuthType::Key => {
                            win.set_sf_auth_idx(1);
                            if let Some(kp) = &parsed.key_path {
                                win.set_sf_secret(kp.clone().into());
                            }
                        }
                        AuthType::Password => {
                            win.set_sf_auth_idx(0);
                            if let Some(pw) = &parsed.password {
                                win.set_sf_secret(pw.clone().into());
                            } else {
                                win.set_sf_secret("".into());
                            }
                        }
                    }
                    let auth_desc = match parsed.auth_type {
                        AuthType::Key => "Private Key (.pem)",
                        AuthType::Password => "Password auth",
                    };
                    let target = if parsed.username.is_empty() {
                        format!("{}:{}", parsed.host, parsed.port)
                    } else {
                        format!("{}@{}:{}", parsed.username, parsed.host, parsed.port)
                    };
                    win.set_sf_ssh_hint(format!("Detected: {auth_desc} • {target}").into());
                } else {
                    win.set_sf_ssh_hint("Enter e.g. ssh -i ~/.ssh/key.pem -p 22 user@host".into());
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_sf_browse_key(move || {
                let c = ctrl.borrow();
                let Some(win) = c.ui.upgrade() else { return };
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Select SSH Private Key")
                    .pick_file()
                {
                    win.set_sf_secret(path.to_string_lossy().to_string().into());
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_sf_cancel(move || {
                let mut c = ctrl.borrow_mut();
                c.editing_server_id = None;
                if let Some(win) = c.ui.upgrade() {
                    win.set_show_server_modal(false);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_sf_save(move || {
                let mut c = ctrl.borrow_mut();
                let Some(win) = c.ui.upgrade() else { return };
                let label = win.get_sf_label().to_string();
                let host = win.get_sf_host().to_string();
                let port: u16 = win.get_sf_port().trim().parse().unwrap_or(22);
                let username = win.get_sf_username().to_string();
                let auth_type = if win.get_sf_auth_idx() == 1 {
                    AuthType::Key
                } else {
                    AuthType::Password
                };
                let secret_str = win.get_sf_secret().to_string();
                let proj_idx = win.get_sf_project_idx();
                let project_id = if proj_idx > 0 {
                    c.projects.get((proj_idx - 1) as usize).map(|p| p.id.clone())
                } else {
                    None
                };

                if label.trim().is_empty() || host.trim().is_empty() || username.trim().is_empty() {
                    win.set_sf_error("Label, host, and username are required".into());
                    return;
                }
                if c.editing_server_id.is_none() && secret_str.is_empty() {
                    win.set_sf_error("Password or private key path is required".into());
                    return;
                }

                let input = ServerInput {
                    label,
                    host,
                    port,
                    username,
                    auth_type,
                    secret: if secret_str.is_empty() {
                        None
                    } else {
                        Some(secret_str)
                    },
                    project_id,
                    jump_host_id: None,
                };

                let res = if let Some(edit_id) = c.editing_server_id.clone() {
                    c.db.update_server(&edit_id, &input)
                } else {
                    c.db.create_server(&input).map(|_| ())
                };

                match res {
                    Ok(()) => {
                        c.editing_server_id = None;
                        win.set_show_server_modal(false);
                        c.reload_sidebar();
                    }
                    Err(err) => {
                        win.set_sf_error(err.into());
                    }
                }
            });
        }

        // ── Tabs & Panel Switching ──
        {
            let ctrl = ctrl.clone();
            ui.on_activate_tab(move |id| {
                let mut c = ctrl.borrow_mut();
                c.activate_tab(id.to_string());
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_close_tab(move |id| {
                let mut c = ctrl.borrow_mut();
                c.close_tab(&id);
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_switch_panel(move |panel| {
                let mut c = ctrl.borrow_mut();
                c.switch_panel(panel.to_string());
            });
        }

        // ── Terminal Controls ──
        {
            let ctrl = ctrl.clone();
            ui.on_term_resized(move |w, h| {
                let mut c = ctrl.borrow_mut();
                c.handle_term_resized(w, h);
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_key_pressed(move |ev| {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(tab) = c.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                        let alt_screen = tab.is_alternate_screen();
                        let app_cursor = tab.is_application_cursor();
                        if let Some(bytes) = key_event_to_bytes(
                            &ev.text,
                            ev.modifiers.control,
                            ev.modifiers.alt,
                            ev.modifiers.meta,
                            alt_screen,
                            app_cursor,
                        ) {
                            if tab.scroll_offset > 0 {
                                tab.scroll_offset = 0;
                                tab.parser.screen_mut().set_scrollback(0);
                                tab.dirty = true;
                            }
                            tab.selection = None;
                            let ssh = c.ssh.clone();
                            c.rt.spawn(async move {
                                ssh.write(&sid, bytes).await;
                            });
                        }
                    }
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_pointer_down(move |x, y, shift| {
                let mut c = ctrl.borrow_mut();
                c.handle_term_pointer_down(x, y, shift);
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_pointer_move(move |x, y| {
                let mut c = ctrl.borrow_mut();
                c.handle_term_pointer_move(x, y);
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_pointer_up(move |x, y| {
                let mut c = ctrl.borrow_mut();
                c.handle_term_pointer_up(x, y);
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_scroll(move |delta_y, x, y| {
                let mut c = ctrl.borrow_mut();
                c.term_drag_pos = (x, y);
                let (row, col) = c.px_to_cell(x, y);
                let pressing = c.term_pointer_pressed;
                let Some(sid) = c.active_tab_id.clone() else { return };
                let mut write_bytes: Option<Vec<u8>> = None;
                let mut scrolled_history = false;
                if let Some(tab) = c.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                    if tab.mouse_reporting_active() || tab.is_alternate_screen() {
                        const TUI_STEP_PX: f32 = 18.0;
                        tab.scroll_accum_y += delta_y;
                        let mut steps = (tab.scroll_accum_y / TUI_STEP_PX) as isize;
                        if steps != 0 {
                            tab.scroll_accum_y -= (steps as f32) * TUI_STEP_PX;
                        } else if delta_y.abs() >= 12.0 {
                            steps = if delta_y > 0.0 { 1 } else { -1 };
                            tab.scroll_accum_y = 0.0;
                        }
                        if steps != 0 {
                            write_bytes = tab.scroll_input_bytes(steps, row, col);
                        }
                    } else if delta_y.abs() > 0.01 {
                        let step = (delta_y / 12.0).round() as isize;
                        let lines = if step == 0 {
                            if delta_y > 0.0 { 1 } else { -1 }
                        } else {
                            step
                        };
                        tab.scroll_by(lines);
                        if pressing {
                            let global = tab.viewport_to_global(row, col);
                            if let Some((start, _)) = tab.selection {
                                tab.selection = Some((start, global));
                                tab.dirty = true;
                            }
                        }
                        scrolled_history = true;
                    }
                }
                if let Some(bytes) = write_bytes {
                    let ssh = c.ssh.clone();
                    c.rt.spawn(async move {
                        ssh.write(&sid, bytes).await;
                    });
                } else if scrolled_history {
                    c.refresh_active_terminal_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_scroll_to(move |ratio| {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(tab) = c.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                        tab.scroll_to_ratio(ratio);
                    }
                    c.refresh_active_terminal_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_jump_bottom(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(tab) = c.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                        tab.jump_to_bottom();
                    }
                    c.refresh_active_terminal_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_save_log(move || {
                let mut c = ctrl.borrow_mut();
                let Some(sid) = c.active_tab_id.clone() else { return };
                let Some((label, text)) = c
                    .open_tabs
                    .iter_mut()
                    .find(|t| t.server_id == sid)
                    .map(|t| (t.label.clone(), t.export_full_text()))
                else {
                    return;
                };
                let default_name = format!("{}-session.log", label.replace(' ', "_"));
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Save Full Terminal Session Log")
                    .set_file_name(&default_name)
                    .save_file()
                {
                    let _ = std::fs::write(path, text);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_clear(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(tab) = c.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                        tab.clear_viewport_preserving_history();
                    }
                    c.refresh_active_terminal_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_ctrl_c(move || {
                let c = ctrl.borrow();
                if let Some(sid) = c.active_tab_id.clone() {
                    let ssh = c.ssh.clone();
                    c.rt.spawn(async move { ssh.write(&sid, vec![0x03]).await; });
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_ctrl_z(move || {
                let c = ctrl.borrow();
                if let Some(sid) = c.active_tab_id.clone() {
                    let ssh = c.ssh.clone();
                    c.rt.spawn(async move { ssh.write(&sid, vec![0x1a]).await; });
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_copy(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(tab) = c.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                        if let Some(text) = tab.selected_text() {
                            if let Ok(mut cb) = arboard::Clipboard::new() {
                                let _ = cb.set_text(text);
                            }
                        }
                    }
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_paste(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Ok(mut cb) = arboard::Clipboard::new() {
                        if let Ok(text) = cb.get_text() {
                            if !text.is_empty() {
                                if let Some(tab) = c.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                                    if tab.scroll_offset > 0 {
                                        tab.jump_to_bottom();
                                    }
                                    tab.selection = None;
                                    tab.dirty = true;
                                }
                                let normalized = text.replace("\r\n", "\r").replace('\n', "\r");
                                let ssh = c.ssh.clone();
                                c.rt.spawn(async move { ssh.write(&sid, normalized.into_bytes()).await; });
                                c.refresh_active_terminal_ui();
                            }
                        }
                    }
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_search_changed(move |q| {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(tab) = c.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                        tab.update_search(&q);
                    }
                    c.refresh_active_terminal_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_search_next(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(tab) = c.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                        tab.search_next();
                    }
                    c.refresh_active_terminal_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_term_search_prev(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(tab) = c.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                        tab.search_prev();
                    }
                    c.refresh_active_terminal_ui();
                }
            });
        }

        // ── Command Playbook (Right Sidebar) ──
        {
            let ctrl = ctrl.clone();
            ui.on_toggle_cmd_group(move |id| {
                let mut c = ctrl.borrow_mut();
                let id = id.to_string();
                if !c.collapsed_cmd_groups.remove(&id) {
                    c.collapsed_cmd_groups.insert(id);
                }
                c.sync_playbook_ui();
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_open_add_cmd_group(move || {
                let mut c = ctrl.borrow_mut();
                if c.active_tab_id.is_none() {
                    return;
                }
                c.cmd_form_mode = Some(CmdFormMode::AddGroup);
                if let Some(win) = c.ui.upgrade() {
                    win.set_cmd_step_form_title("New Command Group".into());
                    win.set_cmd_step_label("".into());
                    win.set_cmd_step_script("".into());
                    win.set_cmd_step_is_group_edit(true);
                    win.set_cmd_modal_error("".into());
                    win.set_show_cmd_step_form(true);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_open_add_cmd_step(move |parent_id| {
                let mut c = ctrl.borrow_mut();
                c.cmd_form_mode = Some(CmdFormMode::AddStep {
                    parent_id: parent_id.to_string(),
                });
                if let Some(win) = c.ui.upgrade() {
                    win.set_cmd_step_form_title("Add Step".into());
                    win.set_cmd_step_label("".into());
                    win.set_cmd_step_script("".into());
                    win.set_cmd_step_is_group_edit(false);
                    win.set_cmd_modal_error("".into());
                    win.set_show_cmd_step_form(true);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_open_edit_cmd(move |id| {
                let mut c = ctrl.borrow_mut();
                let Some(sid) = c.active_tab_id.clone() else { return };
                let Some(item) = c
                    .commands
                    .get(&sid)
                    .and_then(|v| v.iter().find(|x| x.id == id.as_str()))
                    .cloned()
                else {
                    return;
                };
                let is_group = item.parent_id.is_none();
                c.cmd_form_mode = Some(CmdFormMode::Edit {
                    id: item.id,
                    is_group,
                });
                if let Some(win) = c.ui.upgrade() {
                    win.set_cmd_step_form_title(if is_group { "Rename Group" } else { "Edit Step" }.into());
                    win.set_cmd_step_label(item.label.into());
                    win.set_cmd_step_script(item.script.into());
                    win.set_cmd_step_is_group_edit(is_group);
                    win.set_cmd_modal_error("".into());
                    win.set_show_cmd_step_form(true);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_cancel_cmd_form(move || {
                let mut c = ctrl.borrow_mut();
                c.cmd_form_mode = None;
                if let Some(win) = c.ui.upgrade() {
                    win.set_cmd_modal_error("".into());
                    win.set_show_cmd_step_form(false);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_save_cmd_form(move || {
                let mut c = ctrl.borrow_mut();
                let Some(win) = c.ui.upgrade() else { return };
                let Some(sid) = c.active_tab_id.clone() else { return };
                let label = win.get_cmd_step_label().to_string();
                let script = win.get_cmd_step_script().to_string();
                if label.trim().is_empty() {
                    win.set_cmd_modal_error("Label is required.".into());
                    return;
                }
                match c.cmd_form_mode.take() {
                    Some(CmdFormMode::AddGroup) => {
                        let parent_count = c
                            .commands
                            .get(&sid)
                            .map(|list| list.iter().filter(|x| x.parent_id.is_none()).count())
                            .unwrap_or(0) as i64;
                        if let Err(e) = c.db.create_command(&sid, None, label.trim(), "", Some(parent_count)) {
                            c.cmd_form_mode = Some(CmdFormMode::AddGroup);
                            win.set_cmd_modal_error(format!("{e}").into());
                            return;
                        }
                    }
                    Some(CmdFormMode::AddStep { parent_id }) => {
                        if script.trim().is_empty() {
                            c.cmd_form_mode = Some(CmdFormMode::AddStep { parent_id });
                            win.set_cmd_modal_error("Command script is required.".into());
                            return;
                        }
                        let count = c
                            .commands
                            .get(&sid)
                            .map(|v| {
                                v.iter()
                                    .filter(|x| x.parent_id.as_deref() == Some(&parent_id))
                                    .count()
                            })
                            .unwrap_or(0) as i64;
                        if let Err(e) = c.db.create_command(
                            &sid,
                            Some(&parent_id),
                            label.trim(),
                            script.trim(),
                            Some(count),
                        ) {
                            c.cmd_form_mode = Some(CmdFormMode::AddStep { parent_id });
                            win.set_cmd_modal_error(format!("{e}").into());
                            return;
                        }
                    }
                    Some(CmdFormMode::Edit { id, is_group }) => {
                        if !is_group && script.trim().is_empty() {
                            c.cmd_form_mode = Some(CmdFormMode::Edit { id, is_group });
                            win.set_cmd_modal_error("Command script is required.".into());
                            return;
                        }
                        if let Err(e) = c.db.update_command(
                            &id,
                            Some(label.trim()),
                            if is_group { None } else { Some(script.trim()) },
                            None,
                        ) {
                            c.cmd_form_mode = Some(CmdFormMode::Edit { id, is_group });
                            win.set_cmd_modal_error(format!("{e}").into());
                            return;
                        }
                    }
                    None => {}
                }
                win.set_cmd_modal_error("".into());
                win.set_show_cmd_step_form(false);
                c.reload_commands(&sid);
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_delete_cmd(move |id, is_group| {
                let mut c = ctrl.borrow_mut();
                let msg = if is_group {
                    "Delete this group and all its steps?"
                } else {
                    "Delete this step?"
                };
                c.show_confirm(
                    "Delete Playbook Item",
                    msg,
                    "Delete",
                    PendingConfirm::DeleteCommand(id.to_string()),
                );
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_run_cmd_step(move |id| {
                let c = ctrl.borrow();
                let Some(sid) = c.active_tab_id.clone() else { return };
                let Some(item) = c
                    .commands
                    .get(&sid)
                    .and_then(|v| v.iter().find(|x| x.id == id.as_str()))
                    .cloned()
                else {
                    return;
                };
                let _ = c.db.log_command_history(&sid, Some(&item.id), &item.script);
                let ssh = c.ssh.clone();
                let mut payload = item.script;
                payload.push('\n');
                c.rt.spawn(async move {
                    ssh.write(&sid, payload.into_bytes()).await;
                });
                if let Some(win) = c.ui.upgrade() {
                    win.set_term_focus_tick(win.get_term_focus_tick() + 1);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_run_cmd_group(move |group_id| {
                let c = ctrl.borrow();
                let Some(sid) = c.active_tab_id.clone() else { return };
                let steps: Vec<CommandItem> = c
                    .commands
                    .get(&sid)
                    .map(|v| {
                        v.iter()
                            .filter(|x| x.parent_id.as_deref() == Some(group_id.as_str()))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                let ssh = c.ssh.clone();
                let db = c.db.clone();
                c.rt.spawn(async move {
                    for s in steps {
                        let _ = db.log_command_history(&sid, Some(&s.id), &s.script);
                        let mut payload = s.script;
                        payload.push('\n');
                        ssh.write(&sid, payload.into_bytes()).await;
                    }
                });
                if let Some(win) = c.ui.upgrade() {
                    win.set_term_focus_tick(win.get_term_focus_tick() + 1);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_move_cmd_step(move |id, delta| {
                let mut c = ctrl.borrow_mut();
                let Some(sid) = c.active_tab_id.clone() else { return };
                let Some(list) = c.commands.get(&sid) else { return };
                let Some(target) = list.iter().find(|x| x.id == id.as_str()).cloned() else { return };
                let Some(parent_id) = target.parent_id.clone() else { return };
                let mut siblings: Vec<CommandItem> = list
                    .iter()
                    .filter(|x| x.parent_id.as_deref() == Some(&parent_id))
                    .cloned()
                    .collect();
                if let Some(idx) = siblings.iter().position(|x| x.id == id.as_str()) {
                    let new_idx = if delta < 0 {
                        idx.saturating_sub(1)
                    } else {
                        (idx + 1).min(siblings.len().saturating_sub(1))
                    };
                    if new_idx != idx {
                        siblings.swap(idx, new_idx);
                        for (i, step) in siblings.iter().enumerate() {
                            let _ = c.db.update_command(&step.id, None, None, Some(i as i64));
                        }
                        c.reload_commands(&sid);
                    }
                }
            });
        }

        // ── SFTP Callbacks ──
        Self::wire_sftp_callbacks(ui, ctrl);

        // ── Confirm & Prompt Modals ──
        {
            let ctrl = ctrl.clone();
            ui.on_confirm_cancelled(move || {
                let mut c = ctrl.borrow_mut();
                c.pending_confirm = None;
                if let Some(win) = c.ui.upgrade() {
                    win.set_show_confirm_modal(false);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_confirm_accepted(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(win) = c.ui.upgrade() {
                    win.set_show_confirm_modal(false);
                }
                if let Some(action) = c.pending_confirm.take() {
                    c.execute_confirm(action);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_prompt_cancelled(move || {
                let mut c = ctrl.borrow_mut();
                c.pending_prompt = None;
                if let Some(win) = c.ui.upgrade() {
                    win.set_show_prompt_modal(false);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_prompt_submitted(move |val| {
                let mut c = ctrl.borrow_mut();
                if let Some(win) = c.ui.upgrade() {
                    win.set_show_prompt_modal(false);
                }
                if let Some(action) = c.pending_prompt.take() {
                    c.execute_prompt(action, val.to_string());
                }
            });
        }

        // ── Import from Electron Modal ──
        {
            let ctrl = ctrl.clone();
            ui.on_open_import_electron(move || {
                let c = ctrl.borrow();
                let Some(win) = c.ui.upgrade() else { return };
                let default_path = default_migration_file(&c.db)
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                win.set_imp_file_path(default_path.into());
                win.set_imp_password("".into());
                win.set_imp_error("".into());
                win.set_imp_busy(false);
                win.set_show_import_modal(true);
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_imp_browse_file(move || {
                let c = ctrl.borrow();
                let Some(win) = c.ui.upgrade() else { return };
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Select Electron Vault Export JSON")
                    .add_filter("JSON", &["json"])
                    .pick_file()
                {
                    win.set_imp_file_path(path.to_string_lossy().to_string().into());
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_imp_cancel(move || {
                let c = ctrl.borrow();
                if let Some(win) = c.ui.upgrade() {
                    win.set_imp_password("".into());
                    win.set_imp_error("".into());
                    win.set_show_import_modal(false);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_imp_submit(move || {
                let (win, db, rt, tx) = {
                    let c = ctrl.borrow();
                    let Some(win) = c.ui.upgrade() else { return };
                    (win, c.db.clone(), c.rt.clone(), c.async_tx.clone())
                };
                let file_path = win.get_imp_file_path().to_string();
                let pw = win.get_imp_password().to_string();
                if file_path.trim().is_empty() {
                    win.set_imp_error("Please select the Electron export JSON file".into());
                    return;
                }
                if pw.is_empty() {
                    win.set_imp_error("Electron master password is required".into());
                    return;
                }
                win.set_imp_error("".into());
                win.set_imp_busy(true);

                let pb = PathBuf::from(file_path.trim());
                rt.spawn(async move {
                    let res = match tokio::task::spawn_blocking(move || {
                        import_electron_dump(&db, &pb, &pw)
                    })
                    .await
                    {
                        Ok(r) => r,
                        Err(e) => Err(format!("Import task failed: {e}")),
                    };
                    let _ = tx.send(AsyncEvent::ImportDone(res));
                });
            });
        }
    }

    fn wire_sftp_callbacks(ui: &AppWindow, ctrl: &Rc<RefCell<AppController>>) {
        {
            let ctrl = ctrl.clone();
            ui.on_sftp_retry(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    c.reconnect_sftp(&sid);
                    c.sync_sftp_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_local_nav_up(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    let next = if let Some(st) = c.sftp_tabs.get(&sid) {
                        parent_posix(&st.local_path)
                    } else {
                        return;
                    };
                    c.navigate_local(&sid, next);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_remote_nav_up(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    let next = if let Some(st) = c.sftp_tabs.get(&sid) {
                        parent_posix(&st.remote_path)
                    } else {
                        return;
                    };
                    c.navigate_remote(&sid, next);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_local_refresh(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(p) = c.sftp_tabs.get(&sid).map(|s| s.local_path.clone()) {
                        c.navigate_local(&sid, p);
                    }
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_remote_refresh(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(p) = c.sftp_tabs.get(&sid).map(|s| s.remote_path.clone()) {
                        c.navigate_remote(&sid, p);
                    }
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_local_search_changed(move |q| {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                        st.local_search = q.to_string();
                    }
                    c.sync_sftp_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_remote_search_changed(move |q| {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                        st.remote_search = q.to_string();
                    }
                    c.sync_sftp_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_local_sort_changed(move |idx| {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                        st.local_sort = SortMode::from_idx(idx);
                    }
                    c.sync_sftp_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_remote_sort_changed(move |idx| {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                        st.remote_sort = SortMode::from_idx(idx);
                    }
                    c.sync_sftp_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_local_entry_clicked(move |idx| {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    let action = {
                        let Some(st) = c.sftp_tabs.get_mut(&sid) else { return };
                        let vis = visible_entries(&st.local_all, &st.local_search, st.local_sort);
                        let Some(entry) = vis.get(idx as usize) else { return };
                        if entry.is_dir {
                            Some(join_posix(&st.local_path, &entry.name))
                        } else {
                            if !st.local_selected.remove(&entry.name) {
                                st.local_selected.insert(entry.name.clone());
                            }
                            None
                        }
                    };
                    if let Some(next_path) = action {
                        c.navigate_local(&sid, next_path);
                    } else {
                        c.sync_sftp_ui();
                    }
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_remote_entry_clicked(move |idx| {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    let action = {
                        let Some(st) = c.sftp_tabs.get_mut(&sid) else { return };
                        let vis = visible_entries(&st.remote_all, &st.remote_search, st.remote_sort);
                        let Some(entry) = vis.get(idx as usize) else { return };
                        if entry.is_dir {
                            Some(join_posix(&st.remote_path, &entry.name))
                        } else {
                            if !st.remote_selected.remove(&entry.name) {
                                st.remote_selected.insert(entry.name.clone());
                            }
                            None
                        }
                    };
                    if let Some(next_path) = action {
                        c.navigate_remote(&sid, next_path);
                    } else {
                        c.sync_sftp_ui();
                    }
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_local_entry_toggled(move |idx| {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                        let vis = visible_entries(&st.local_all, &st.local_search, st.local_sort);
                        if let Some(entry) = vis.get(idx as usize) {
                            if !st.local_selected.remove(&entry.name) {
                                st.local_selected.insert(entry.name.clone());
                            }
                        }
                    }
                    c.sync_sftp_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_remote_entry_toggled(move |idx| {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                        let vis = visible_entries(&st.remote_all, &st.remote_search, st.remote_sort);
                        if let Some(entry) = vis.get(idx as usize) {
                            if !st.remote_selected.remove(&entry.name) {
                                st.remote_selected.insert(entry.name.clone());
                            }
                        }
                    }
                    c.sync_sftp_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_local_toggle_all(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                        let vis = visible_entries(&st.local_all, &st.local_search, st.local_sort);
                        let all_sel = !vis.is_empty() && vis.iter().all(|e| st.local_selected.contains(&e.name));
                        for e in vis {
                            if all_sel {
                                st.local_selected.remove(&e.name);
                            } else {
                                st.local_selected.insert(e.name);
                            }
                        }
                    }
                    c.sync_sftp_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_remote_toggle_all(move || {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                        let vis = visible_entries(&st.remote_all, &st.remote_search, st.remote_sort);
                        let all_sel = !vis.is_empty() && vis.iter().all(|e| st.remote_selected.contains(&e.name));
                        for e in vis {
                            if all_sel {
                                st.remote_selected.remove(&e.name);
                            } else {
                                st.remote_selected.insert(e.name);
                            }
                        }
                    }
                    c.sync_sftp_ui();
                }
            });
        }

        // Folder / Rename / Delete
        {
            let ctrl = ctrl.clone();
            ui.on_local_new_folder(move || {
                ctrl.borrow_mut().show_prompt("New Local Folder", "Folder name", "", PendingPrompt::NewLocalFolder);
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_remote_new_folder(move || {
                ctrl.borrow_mut().show_prompt("New Remote Folder", "Folder name", "", PendingPrompt::NewRemoteFolder);
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_local_rename(move || {
                let mut c = ctrl.borrow_mut();
                let current = c.active_tab_id.as_ref().and_then(|sid| {
                    c.sftp_tabs.get(sid).and_then(|st| st.local_selected.iter().next().cloned())
                });
                if let Some(name) = current {
                    c.show_prompt("Rename Local Item", "New name", &name, PendingPrompt::RenameLocal(name.clone()));
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_remote_rename(move || {
                let mut c = ctrl.borrow_mut();
                let current = c.active_tab_id.as_ref().and_then(|sid| {
                    c.sftp_tabs.get(sid).and_then(|st| st.remote_selected.iter().next().cloned())
                });
                if let Some(name) = current {
                    c.show_prompt("Rename Remote Item", "New name", &name, PendingPrompt::RenameRemote(name.clone()));
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_local_delete(move || {
                let mut c = ctrl.borrow_mut();
                let items: Vec<String> = c.active_tab_id.as_ref().and_then(|sid| {
                    c.sftp_tabs.get(sid).map(|st| st.local_selected.iter().cloned().collect())
                }).unwrap_or_default();
                if items.is_empty() { return; }
                let msg = format!("Delete {} local item(s)? This cannot be undone.", items.len());
                c.show_confirm("Delete Local Items", &msg, "Delete", PendingConfirm::DeleteLocal(items));
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_remote_delete(move || {
                let mut c = ctrl.borrow_mut();
                let items: Vec<(String, bool)> = c.active_tab_id.as_ref().and_then(|sid| {
                    c.sftp_tabs.get(sid).map(|st| {
                        st.remote_all.iter()
                            .filter(|e| st.remote_selected.contains(&e.name))
                            .map(|e| (e.name.clone(), e.is_dir))
                            .collect()
                    })
                }).unwrap_or_default();
                if items.is_empty() { return; }
                let msg = format!("Delete {} remote item(s)? This cannot be undone.", items.len());
                c.show_confirm("Delete Remote Items", &msg, "Delete", PendingConfirm::DeleteRemote(items));
            });
        }

        // Upload / Download / Cancel
        {
            let ctrl = ctrl.clone();
            ui.on_sftp_upload(move || {
                ctrl.borrow_mut().start_upload();
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_sftp_download(move || {
                ctrl.borrow_mut().start_download();
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_sftp_cancel_transfer(move || {
                let c = ctrl.borrow();
                if let Some(sid) = &c.active_tab_id {
                    if let Some(tid) = c.sftp_tabs.get(sid).and_then(|st| st.active_transfer_id.clone()) {
                        let sftp = c.sftp.clone();
                        c.rt.spawn(async move {
                            sftp.cancel_transfer(&tid).await;
                        });
                    }
                }
            });
        }

        // Mappings
        {
            let ctrl = ctrl.clone();
            ui.on_sftp_select_mapping(move |idx| {
                let mut c = ctrl.borrow_mut();
                let Some(sid) = c.active_tab_id.clone() else { return };
                let selected_m = c.sftp_tabs.get(&sid).and_then(|st| {
                    if idx <= 0 { None } else { st.mappings.get((idx - 1) as usize).cloned() }
                });
                if let Some(m) = selected_m {
                    let steps = c.db.list_mapping_steps(&m.id).unwrap_or_default();
                    if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                        st.active_mapping_id = Some(m.id.clone());
                        st.local_path = m.local_path.clone();
                        st.remote_path = m.remote_path.clone();
                        st.mapping_steps = steps;
                    }
                    c.navigate_local(&sid, m.local_path);
                    c.navigate_remote(&sid, m.remote_path);
                } else if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                    st.active_mapping_id = None;
                    st.mapping_steps.clear();
                    c.sync_sftp_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_sftp_open_new_mapping(move || {
                let mut c = ctrl.borrow_mut();
                c.editing_mapping_id = None;
                if let Some(win) = c.ui.upgrade() {
                    win.set_editing_mapping(false);
                    win.set_mapping_form_label("".into());
                    win.set_show_mapping_form(!win.get_show_mapping_form());
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_sftp_open_edit_mapping(move || {
                let mut c = ctrl.borrow_mut();
                let Some(sid) = c.active_tab_id.clone() else { return };
                let active_m = c.sftp_tabs.get(&sid).and_then(|st| {
                    let mid = st.active_mapping_id.as_deref()?;
                    st.mappings.iter().find(|m| m.id == mid).cloned()
                });
                if let Some(m) = active_m {
                    c.editing_mapping_id = Some(m.id);
                    if let Some(win) = c.ui.upgrade() {
                        win.set_editing_mapping(true);
                        win.set_mapping_form_label(m.label.into());
                        win.set_show_mapping_form(true);
                    }
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_sftp_save_mapping(move || {
                let mut c = ctrl.borrow_mut();
                let Some(win) = c.ui.upgrade() else { return };
                let Some(sid) = c.active_tab_id.clone() else { return };
                let label = win.get_mapping_form_label().to_string();
                if label.trim().is_empty() { return; }
                let (lp, rp) = match c.sftp_tabs.get(&sid) {
                    Some(st) => (st.local_path.clone(), st.remote_path.clone()),
                    None => return,
                };
                if let Some(edit_id) = c.editing_mapping_id.take() {
                    if c.db.update_sftp_mapping(&edit_id, &label, &lp, &rp).is_ok() {
                        let mappings = c.db.list_sftp_mappings(&sid).unwrap_or_default();
                        if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                            st.mappings = mappings;
                            st.push_log(format!("Mapping \"{}\" updated", label.trim()));
                        }
                    }
                } else if let Ok(m) = c.db.create_sftp_mapping(&sid, &label, &lp, &rp) {
                    let mappings = c.db.list_sftp_mappings(&sid).unwrap_or_default();
                    let steps = c.db.list_mapping_steps(&m.id).unwrap_or_default();
                    if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                        st.mappings = mappings;
                        st.active_mapping_id = Some(m.id.clone());
                        st.mapping_steps = steps;
                        st.push_log(format!("Mapping \"{}\" saved", m.label));
                    }
                }
                win.set_show_mapping_form(false);
                win.set_mapping_form_label("".into());
                c.sync_sftp_ui();
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_sftp_delete_mapping(move || {
                let mut c = ctrl.borrow_mut();
                let mid = c.active_tab_id.as_ref().and_then(|sid| {
                    c.sftp_tabs.get(sid).and_then(|st| st.active_mapping_id.clone())
                });
                if let Some(id) = mid {
                    c.show_confirm("Delete Mapping", "Delete this saved mapping?", "Delete", PendingConfirm::DeleteMapping(id));
                }
            });
        }

        // Mapping Playbook Steps
        {
            let ctrl = ctrl.clone();
            ui.on_toggle_mstep_group(move |id| {
                let mut c = ctrl.borrow_mut();
                if let Some(sid) = c.active_tab_id.clone() {
                    if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                        let id = id.to_string();
                        if !st.collapsed_mstep_groups.remove(&id) {
                            st.collapsed_mstep_groups.insert(id);
                        }
                    }
                    c.sync_sftp_ui();
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_open_add_mstep_group(move || {
                let mut c = ctrl.borrow_mut();
                let Some(sid) = c.active_tab_id.clone() else { return };
                if c.sftp_tabs.get(&sid).and_then(|s| s.active_mapping_id.as_ref()).is_none() {
                    return;
                }
                c.mstep_form_mode = Some(MstepFormMode::AddGroup);
                if let Some(win) = c.ui.upgrade() {
                    win.set_mstep_form_title("New Mapping Group".into());
                    win.set_mstep_label("".into());
                    win.set_mstep_script("".into());
                    win.set_mstep_ctx_idx(0);
                    win.set_mstep_is_group_edit(true);
                    win.set_mstep_modal_error("".into());
                    win.set_show_mstep_form(true);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_open_add_mstep(move |parent_id| {
                let mut c = ctrl.borrow_mut();
                c.mstep_form_mode = Some(MstepFormMode::AddStep { parent_id: parent_id.to_string() });
                if let Some(win) = c.ui.upgrade() {
                    win.set_mstep_form_title("Add Mapping Step".into());
                    win.set_mstep_label("".into());
                    win.set_mstep_script("".into());
                    win.set_mstep_ctx_idx(0);
                    win.set_mstep_is_group_edit(false);
                    win.set_mstep_modal_error("".into());
                    win.set_show_mstep_form(true);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_open_edit_mstep(move |id| {
                let mut c = ctrl.borrow_mut();
                let Some(sid) = c.active_tab_id.clone() else { return };
                let step = c.sftp_tabs.get(&sid).and_then(|st| st.mapping_steps.iter().find(|x| x.id == id.as_str()).cloned());
                let Some(step) = step else { return };
                let is_group = step.parent_id.is_none();
                c.mstep_form_mode = Some(MstepFormMode::Edit { id: step.id, is_group });
                if let Some(win) = c.ui.upgrade() {
                    win.set_mstep_form_title(if is_group { "Rename Group" } else { "Edit Mapping Step" }.into());
                    win.set_mstep_label(step.label.into());
                    win.set_mstep_script(step.script.into());
                    win.set_mstep_ctx_idx(if step.exec_context == ExecContext::Remote { 1 } else { 0 });
                    win.set_mstep_is_group_edit(is_group);
                    win.set_mstep_modal_error("".into());
                    win.set_show_mstep_form(true);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_cancel_mstep_form(move || {
                let mut c = ctrl.borrow_mut();
                c.mstep_form_mode = None;
                if let Some(win) = c.ui.upgrade() {
                    win.set_mstep_modal_error("".into());
                    win.set_show_mstep_form(false);
                }
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_save_mstep_form(move || {
                let mut c = ctrl.borrow_mut();
                let Some(win) = c.ui.upgrade() else { return };
                let Some(sid) = c.active_tab_id.clone() else { return };
                let Some(mid) = c.sftp_tabs.get(&sid).and_then(|s| s.active_mapping_id.clone()) else { return };
                let label = win.get_mstep_label().to_string();
                let script = win.get_mstep_script().to_string();
                let ctx = if win.get_mstep_ctx_idx() == 1 { ExecContext::Remote } else { ExecContext::Local };
                if label.trim().is_empty() {
                    win.set_mstep_modal_error("Label is required.".into());
                    return;
                }

                match c.mstep_form_mode.take() {
                    Some(MstepFormMode::AddGroup) => {
                        let count = c.sftp_tabs.get(&sid)
                            .map(|s| s.mapping_steps.iter().filter(|x| x.parent_id.is_none()).count())
                            .unwrap_or(0) as i64;
                        if let Err(e) = c.db.create_mapping_step(&mid, None, label.trim(), "", ExecContext::Local, Some(count)) {
                            c.mstep_form_mode = Some(MstepFormMode::AddGroup);
                            win.set_mstep_modal_error(format!("{e}").into());
                            return;
                        }
                    }
                    Some(MstepFormMode::AddStep { parent_id }) => {
                        if script.trim().is_empty() {
                            c.mstep_form_mode = Some(MstepFormMode::AddStep { parent_id });
                            win.set_mstep_modal_error("Command script is required.".into());
                            return;
                        }
                        let count = c.sftp_tabs.get(&sid)
                            .map(|s| s.mapping_steps.iter().filter(|x| x.parent_id.as_deref() == Some(&parent_id)).count())
                            .unwrap_or(0) as i64;
                        if let Err(e) = c.db.create_mapping_step(&mid, Some(&parent_id), label.trim(), script.trim(), ctx, Some(count)) {
                            c.mstep_form_mode = Some(MstepFormMode::AddStep { parent_id });
                            win.set_mstep_modal_error(format!("{e}").into());
                            return;
                        }
                    }
                    Some(MstepFormMode::Edit { id, is_group }) => {
                        if !is_group && script.trim().is_empty() {
                            c.mstep_form_mode = Some(MstepFormMode::Edit { id, is_group });
                            win.set_mstep_modal_error("Command script is required.".into());
                            return;
                        }
                        if let Err(e) = c.db.update_mapping_step(&id, label.trim(), if is_group { None } else { Some(script.trim()) }, ctx) {
                            c.mstep_form_mode = Some(MstepFormMode::Edit { id, is_group });
                            win.set_mstep_modal_error(format!("{e}").into());
                            return;
                        }
                    }
                    None => {}
                }
                let steps = c.db.list_mapping_steps(&mid).unwrap_or_default();
                if let Some(st) = c.sftp_tabs.get_mut(&sid) {
                    st.mapping_steps = steps;
                }
                win.set_mstep_modal_error("".into());
                win.set_show_mstep_form(false);
                c.sync_sftp_ui();
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_delete_mstep(move |id, is_group| {
                let mut c = ctrl.borrow_mut();
                let msg = if is_group { "Delete this group and all its steps?" } else { "Delete this step?" };
                c.show_confirm("Delete Step", msg, "Delete", PendingConfirm::DeleteMappingStep(id.to_string()));
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_run_mstep(move |id| {
                Self::run_mapping_steps(&ctrl, vec![id.to_string()]);
            });
        }
        {
            let ctrl = ctrl.clone();
            ui.on_run_mstep_group(move |group_id| {
                let ids: Vec<String> = {
                    let c = ctrl.borrow();
                    let Some(sid) = &c.active_tab_id else { return };
                    let Some(st) = c.sftp_tabs.get(sid) else { return };
                    st.mapping_steps.iter()
                        .filter(|x| x.parent_id.as_deref() == Some(group_id.as_str()))
                        .map(|x| x.id.clone())
                        .collect()
                };
                Self::run_mapping_steps(&ctrl, ids);
            });
        }
    }

    fn run_mapping_steps(ctrl: &Rc<RefCell<AppController>>, step_ids: Vec<String>) {
        if step_ids.is_empty() { return; }
        let (sid, cwd, steps, ssh, rt, tx) = {
            let mut c = ctrl.borrow_mut();
            let Some(sid) = c.active_tab_id.clone() else { return };
            let Some(st) = c.sftp_tabs.get_mut(&sid) else { return };
            let Some(mid) = st.active_mapping_id.as_deref() else { return };
            let cwd = st.mappings.iter().find(|m| m.id == mid).map(|m| m.local_path.clone()).unwrap_or_else(|| st.local_path.clone());
            let steps: Vec<MappingStep> = step_ids.iter().filter_map(|id| st.mapping_steps.iter().find(|s| &s.id == id).cloned()).collect();
            for s in &steps {
                st.running_msteps.insert(s.id.clone());
            }
            c.sync_sftp_ui();
            (sid, cwd, steps, c.ssh.clone(), c.rt.clone(), c.async_tx.clone())
        };

        rt.spawn(async move {
            for step in steps {
                let step_id = step.id.clone();
                let ctx_str = step.exec_context.as_str();
                let log_cmd = format!("$ {}  [{}]", step.script, ctx_str);
                let _ = tx.send(AsyncEvent::MappingStepLog {
                    server_id: sid.clone(),
                    log: log_cmd,
                });

                let mut result_logs = Vec::new();
                if step.exec_context == ExecContext::Local {
                    match exec_local_script(&cwd, &step.script).await {
                        Ok((stdout, stderr, code)) => {
                            for line in stdout.trim().lines() {
                                result_logs.push(format!("  {line}"));
                            }
                            for line in stderr.trim().lines() {
                                result_logs.push(format!("  {line}"));
                            }
                            if code == 0 {
                                result_logs.push(format!("✓ {}", step.label));
                            } else {
                                result_logs.push(format!("✗ {} (exit {code})", step.label));
                            }
                        }
                        Err(err) => {
                            result_logs.push(format!("✗ {}: {err}", step.label));
                        }
                    }
                } else {
                    let mut payload = step.script.clone();
                    payload.push('\n');
                    ssh.write(&sid, payload.into_bytes()).await;
                    result_logs.push(format!("✓ {} (sent to terminal)", step.label));
                }

                let _ = tx.send(AsyncEvent::MappingStepDone {
                    server_id: sid.clone(),
                    step_id,
                    logs: result_logs,
                });
            }
        });
    }

    // ── Core State Helpers ───────────────────────────────────────────────────

    fn reload_sidebar(&mut self) {
        self.projects = self.db.list_projects().unwrap_or_default();
        self.servers = self.db.list_servers().unwrap_or_default();
        self.sync_sidebar_ui();
    }

    fn sync_sidebar_ui(&self) {
        let Some(win) = self.ui.upgrade() else { return };
        let q = self.server_search.trim().to_lowercase();
        let filtered: Vec<&Server> = if q.is_empty() {
            self.servers.iter().collect()
        } else {
            self.servers
                .iter()
                .filter(|s| {
                    s.label.to_lowercase().contains(&q)
                        || s.host.to_lowercase().contains(&q)
                        || s.username.to_lowercase().contains(&q)
                })
                .collect()
        };

        let mut rows: Vec<ServerData> = Vec::new();
        for proj in &self.projects {
            let members: Vec<&&Server> = filtered
                .iter()
                .filter(|s| s.project_id.as_deref() == Some(&proj.id))
                .collect();
            if !q.is_empty() && !proj.name.to_lowercase().contains(&q) && members.is_empty() {
                continue;
            }
            let is_col = self.collapsed_projects.contains(&proj.id);
            let p_color_val = parse_hex_color(&proj.color);
            rows.push(ServerData {
                id: proj.id.clone().into(),
                label: proj.name.clone().into(),
                initial: "".into(),
                host: "".into(),
                port: 0,
                username: "".into(),
                auth_type: "".into(),
                project_id: proj.id.clone().into(),
                project_color: proj.color.clone().into(),
                project_color_val: p_color_val,
                is_header: true,
                header_count: members.len() as i32,
                collapsed: is_col,
            });
            if !is_col {
                for s in members {
                    let initial: String = s
                        .label
                        .chars()
                        .next()
                        .map(|ch| ch.to_uppercase().to_string())
                        .unwrap_or_else(|| "?".to_string());
                    rows.push(ServerData {
                        id: s.id.clone().into(),
                        label: s.label.clone().into(),
                        initial: initial.into(),
                        host: s.host.clone().into(),
                        port: s.port as i32,
                        username: s.username.clone().into(),
                        auth_type: s.auth_type.as_str().into(),
                        project_id: proj.id.clone().into(),
                        project_color: proj.color.clone().into(),
                        project_color_val: p_color_val,
                        is_header: false,
                        header_count: 0,
                        collapsed: false,
                    });
                }
            }
        }

        let ungrouped: Vec<&&Server> = filtered.iter().filter(|s| s.project_id.is_none()).collect();
        if !ungrouped.is_empty() {
            let is_col = self.collapsed_projects.contains("__ungrouped__");
            let u_color_val = parse_hex_color("#475569");
            rows.push(ServerData {
                id: "__ungrouped__".into(),
                label: "No Project".into(),
                initial: "".into(),
                host: "".into(),
                port: 0,
                username: "".into(),
                auth_type: "".into(),
                project_id: "".into(),
                project_color: "#475569".into(),
                project_color_val: u_color_val,
                is_header: true,
                header_count: ungrouped.len() as i32,
                collapsed: is_col,
            });
            if !is_col {
                for s in ungrouped {
                    let initial: String = s
                        .label
                        .chars()
                        .next()
                        .map(|ch| ch.to_uppercase().to_string())
                        .unwrap_or_else(|| "?".to_string());
                    rows.push(ServerData {
                        id: s.id.clone().into(),
                        label: s.label.clone().into(),
                        initial: initial.into(),
                        host: s.host.clone().into(),
                        port: s.port as i32,
                        username: s.username.clone().into(),
                        auth_type: s.auth_type.as_str().into(),
                        project_id: "".into(),
                        project_color: "#475569".into(),
                        project_color_val: u_color_val,
                        is_header: false,
                        header_count: 0,
                        collapsed: false,
                    });
                }
            }
        }

        win.set_sidebar_items(ModelRc::new(VecModel::from(rows)));
    }

    fn open_server_modal(&mut self, server_id: Option<String>) {
        let Some(win) = self.ui.upgrade() else { return };
        let mut p_names: Vec<SharedString> = vec!["No Project".into()];
        for p in &self.projects {
            p_names.push(p.name.clone().into());
        }
        win.set_sf_project_names(ModelRc::new(VecModel::from(p_names)));
        win.set_sf_error("".into());
        win.set_sf_ssh_command("".into());
        win.set_sf_ssh_hint("".into());
        self.last_auto_label = None;
        win.set_sf_saving(false);

        if let Some(id) = server_id {
            if let Some(srv) = self.servers.iter().find(|s| s.id == id).cloned() {
                self.editing_server_id = Some(id);
                win.set_server_form_is_edit(true);
                win.set_sf_label(srv.label.into());
                win.set_sf_host(srv.host.into());
                win.set_sf_port(srv.port.to_string().into());
                win.set_sf_username(srv.username.into());
                win.set_sf_auth_idx(if srv.auth_type == AuthType::Key { 1 } else { 0 });
                win.set_sf_secret("".into());
                let p_idx = srv
                    .project_id
                    .as_deref()
                    .and_then(|pid| self.projects.iter().position(|p| p.id == pid))
                    .map(|i| (i + 1) as i32)
                    .unwrap_or(0);
                win.set_sf_project_idx(p_idx);
                win.set_show_server_modal(true);
            }
        } else {
            self.editing_server_id = None;
            win.set_server_form_is_edit(false);
            win.set_sf_label("".into());
            win.set_sf_host("".into());
            win.set_sf_port("22".into());
            win.set_sf_username("".into());
            win.set_sf_auth_idx(0);
            win.set_sf_secret("".into());
            win.set_sf_project_idx(0);
            win.set_show_server_modal(true);
        }
    }

    fn open_server_tab(&mut self, server_id: &str) {
        let Some(srv) = self.servers.iter().find(|s| s.id == server_id).cloned() else { return };
        let already_open = self.open_tabs.iter().any(|t| t.server_id == server_id);
        if !already_open {
            let mut tab = TerminalTabState::new(srv.id.clone(), srv.label.clone());
            let _ = tab.resize_px(self.term_px_w, self.term_px_h, &self.term_font, self.term_scale);
            let cols = tab.cols as u32;
            let rows = tab.rows as u32;
            self.open_tabs.push(tab);

            let ssh = self.ssh.clone();
            let sid = srv.id.clone();
            let ev_tx = self.ssh_event_tx.clone();
            self.rt.spawn(async move {
                ssh.connect(sid, cols, rows, ev_tx).await;
            });
        }
        self.activate_tab(srv.id);
    }

    fn activate_tab(&mut self, server_id: String) {
        self.active_tab_id = Some(server_id.clone());
        self.sync_tabs_ui();
        self.reload_commands(&server_id);
        if self.active_panel == "sftp" {
            self.ensure_or_refresh_sftp(&server_id);
            self.sync_sftp_ui();
        } else if let Some(win) = self.ui.upgrade() {
            win.set_term_focus_tick(win.get_term_focus_tick() + 1);
        }
        self.refresh_active_terminal_ui();
    }

    fn close_tab(&mut self, server_id: &str) {
        let idx = self.open_tabs.iter().position(|t| t.server_id == server_id);
        self.open_tabs.retain(|t| t.server_id != server_id);
        self.sftp_tabs.remove(server_id);

        let ssh = self.ssh.clone();
        let sftp = self.sftp.clone();
        let sid = server_id.to_string();
        self.rt.spawn(async move {
            ssh.disconnect(&sid).await;
            sftp.disconnect(&sid).await;
        });

        if self.active_tab_id.as_deref() == Some(server_id) {
            self.active_tab_id = idx.and_then(|i| {
                self.open_tabs
                    .get(i)
                    .or_else(|| i.checked_sub(1).and_then(|p| self.open_tabs.get(p)))
                    .map(|t| t.server_id.clone())
            });
        }
        self.sync_tabs_ui();
        if let Some(new_sid) = self.active_tab_id.clone() {
            self.reload_commands(&new_sid);
            if self.active_panel == "sftp" {
                self.ensure_sftp_connected(&new_sid);
                self.sync_sftp_ui();
            }
        }
        self.refresh_active_terminal_ui();
    }

    fn sync_tabs_ui(&self) {
        let Some(win) = self.ui.upgrade() else { return };
        let tabs: Vec<TabData> = self
            .open_tabs
            .iter()
            .map(|t| TabData {
                server_id: t.server_id.clone().into(),
                label: t.label.clone().into(),
            })
            .collect();
        win.set_open_tabs(ModelRc::new(VecModel::from(tabs)));
        win.set_active_tab_id(self.active_tab_id.clone().unwrap_or_default().into());
    }

    fn switch_panel(&mut self, panel: String) {
        self.active_panel = panel.clone();
        if let Some(win) = self.ui.upgrade() {
            win.set_active_panel(panel.clone().into());
        }
        if panel == "sftp" {
            if let Some(sid) = self.active_tab_id.clone() {
                self.ensure_or_refresh_sftp(&sid);
                self.sync_sftp_ui();
            }
        } else {
            if let Some(win) = self.ui.upgrade() {
                win.set_term_focus_tick(win.get_term_focus_tick() + 1);
            }
            self.refresh_active_terminal_ui();
        }
    }

    fn handle_ssh_event(&mut self, ev: SshEvent) {
        match ev {
            SshEvent::Connected { server_id } => {
                if let Some(tab) = self.open_tabs.iter_mut().find(|t| t.server_id == server_id) {
                    tab.conn_state = TermConnState::Connected;
                    tab.status_message = "Connected".to_string();
                    let cols = tab.cols as u32;
                    let rows = tab.rows as u32;
                    let ssh = self.ssh.clone();
                    let sid = server_id.clone();
                    self.rt.spawn(async move {
                        ssh.resize(&sid, cols, rows).await;
                    });
                }
            }
            SshEvent::Data { server_id, bytes } => {
                if let Some(tab) = self.open_tabs.iter_mut().find(|t| t.server_id == server_id) {
                    tab.process_bytes(&bytes);
                }
            }
            SshEvent::Error { server_id, message } => {
                if let Some(tab) = self.open_tabs.iter_mut().find(|t| t.server_id == server_id) {
                    tab.conn_state = TermConnState::Failed;
                    tab.status_message = "Connection failed".to_string();
                    let line = format!("\r\n\x1b[31mFailed: {message}\x1b[0m\r\n");
                    tab.process_bytes(line.as_bytes());
                }
            }
            SshEvent::Closed { server_id } => {
                let should_close = self
                    .open_tabs
                    .iter()
                    .find(|t| t.server_id == server_id)
                    .is_some_and(|t| t.conn_state == TermConnState::Connected);
                if should_close {
                    self.close_tab(&server_id);
                } else if let Some(tab) = self.open_tabs.iter_mut().find(|t| t.server_id == server_id) {
                    tab.conn_state = TermConnState::Failed;
                    tab.status_message = "Disconnected".to_string();
                    tab.process_bytes(b"\r\n\x1b[33mSession closed by remote host.\x1b[0m\r\n");
                }
            }
        }
    }

    fn handle_term_resized(&mut self, w: f32, h: f32) {
        if w <= 20.0 || h <= 20.0 {
            return;
        }
        self.term_px_w = w;
        self.term_px_h = h;
        if let Some(sid) = self.active_tab_id.clone() {
            if let Some(tab) = self.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                if let Some((cols, rows)) = tab.resize_px(w, h, &self.term_font, self.term_scale) {
                    let ssh = self.ssh.clone();
                    self.rt.spawn(async move {
                        ssh.resize(&sid, cols as u32, rows as u32).await;
                    });
                }
            }
            self.refresh_active_terminal_ui();
        }
    }

    fn px_to_cell_dims(&self, x: f32, y: f32, cols: u16, rows: u16) -> (u16, u16) {
        let max_c = cols.saturating_sub(1);
        let max_r = rows.saturating_sub(1);
        let col = if self.term_px_w > 1.0 {
            ((x.clamp(0.0, self.term_px_w - 0.01) / self.term_px_w) * cols as f32).floor() as u16
        } else {
            0
        }
        .min(max_c);
        let row = if self.term_px_h > 1.0 {
            ((y.clamp(0.0, self.term_px_h - 0.01) / self.term_px_h) * rows as f32).floor() as u16
        } else {
            0
        }
        .min(max_r);
        (row, col)
    }

    fn px_to_cell(&self, x: f32, y: f32) -> (u16, u16) {
        if let Some(sid) = &self.active_tab_id {
            if let Some(tab) = self.open_tabs.iter().find(|t| &t.server_id == sid) {
                return self.px_to_cell_dims(x, y, tab.cols, tab.rows);
            }
        }
        let col = (((x.max(0.0) * self.term_scale) as usize) / self.term_font.cell_w) as u16;
        let row = (((y.max(0.0) * self.term_scale) as usize) / self.term_font.cell_h) as u16;
        (row, col)
    }

    fn handle_term_pointer_down(&mut self, x: f32, y: f32, shift: bool) {
        self.term_pointer_pressed = true;
        self.term_drag_pos = (x, y);
        self.term_autoscroll_accum = 0.0;
        let cell = self.px_to_cell(x, y);
        if let Some(sid) = self.active_tab_id.clone() {
            let mut mouse_bytes = None;
            let mut global_clicked = None;
            let mut use_multi_click = false;
            if let Some(tab) = self.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                if let Some(bytes) = tab.mouse_click_bytes(cell.0, cell.1, true) {
                    mouse_bytes = Some(bytes);
                    tab.selection = None;
                } else {
                    let global = tab.viewport_to_global(cell.0, cell.1);
                    global_clicked = Some(global);
                    if shift {
                        if let Some((start, _)) = tab.selection {
                            tab.selection = Some((start, global));
                            tab.dirty = true;
                            use_multi_click = true;
                        } else {
                            tab.selection = Some((global, global));
                            tab.dirty = true;
                        }
                    } else {
                        let now = std::time::Instant::now();
                        let count = match self.term_last_click {
                            Some((t, prev_pos, prev_c))
                                if now.duration_since(t) <= Duration::from_millis(420)
                                    && prev_pos == global =>
                            {
                                if prev_c >= 3 { 1 } else { prev_c + 1 }
                            }
                            _ => 1,
                        };
                        self.term_last_click = Some((now, global, count));
                        match count {
                            2 => {
                                tab.selection = Some(tab.word_bounds_at(global.0, global.1));
                                use_multi_click = true;
                            }
                            3 => {
                                tab.selection = Some(tab.line_bounds_at(global.0));
                                use_multi_click = true;
                            }
                            _ => {
                                tab.selection = Some((global, global));
                            }
                        }
                        tab.dirty = true;
                    }
                }
            }
            if !use_multi_click && shift {
                if let Some(g) = global_clicked {
                    self.term_last_click = Some((std::time::Instant::now(), g, 1));
                }
            }
            if let Some(bytes) = mouse_bytes {
                let ssh = self.ssh.clone();
                self.rt.spawn(async move {
                    ssh.write(&sid, bytes).await;
                });
            } else {
                self.refresh_active_terminal_ui();
            }
        }
    }

    fn handle_term_pointer_move(&mut self, x: f32, y: f32) {
        self.term_drag_pos = (x, y);
        let cell = self.px_to_cell(x, y);
        if let Some(sid) = self.active_tab_id.clone() {
            if let Some(tab) = self.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                if tab.mouse_reporting_active() {
                    return;
                }
                let global = tab.viewport_to_global(cell.0, cell.1);
                if let Some((start, _)) = tab.selection {
                    if global != start {
                        // Once the pointer drags to another cell, revert from multi-click lock
                        if let Some((t, pos, _)) = self.term_last_click {
                            self.term_last_click = Some((t, pos, 1));
                        }
                        tab.selection = Some((start, global));
                        tab.dirty = true;
                    } else if matches!(self.term_last_click, Some((_, _, 1))) {
                        tab.selection = Some((start, global));
                        tab.dirty = true;
                    }
                }
            }
            self.refresh_active_terminal_ui();
        }
    }

    fn handle_term_pointer_up(&mut self, x: f32, y: f32) {
        self.term_pointer_pressed = false;
        self.term_autoscroll_accum = 0.0;
        let cell = self.px_to_cell(x, y);
        if let Some(sid) = self.active_tab_id.clone() {
            let mut mouse_bytes = None;
            let keep_multi_click = matches!(self.term_last_click, Some((_, _, 2 | 3)));
            if let Some(tab) = self.open_tabs.iter_mut().find(|t| t.server_id == sid) {
                mouse_bytes = tab.mouse_click_bytes(cell.0, cell.1, false);
                if mouse_bytes.is_none() && !keep_multi_click {
                    let global = tab.viewport_to_global(cell.0, cell.1);
                    if let Some((start, _)) = tab.selection {
                        tab.selection = Some((start, global));
                        tab.dirty = true;
                    }
                }
            }
            if let Some(bytes) = mouse_bytes {
                let ssh = self.ssh.clone();
                self.rt.spawn(async move {
                    ssh.write(&sid, bytes).await;
                });
            } else {
                self.refresh_active_terminal_ui();
            }
        }
    }

    fn step_term_drag_autoscroll(&mut self) {
        if self.active_panel != "terminal" {
            return;
        }
        let (x, y) = self.term_drag_pos;
        let dir_speed = if y < 0.0 {
            ((-y) / 22.0).clamp(0.25, 4.0)
        } else if y > self.term_px_h {
            -((y - self.term_px_h) / 22.0).clamp(0.25, 4.0)
        } else {
            self.term_autoscroll_accum = 0.0;
            return;
        };

        self.term_autoscroll_accum += dir_speed;
        let lines = if self.term_autoscroll_accum >= 1.0 {
            let n = self.term_autoscroll_accum.floor() as isize;
            self.term_autoscroll_accum -= n as f32;
            n
        } else if self.term_autoscroll_accum <= -1.0 {
            let n = self.term_autoscroll_accum.ceil() as isize;
            self.term_autoscroll_accum -= n as f32;
            n
        } else {
            return;
        };

        let (row, col) = self.px_to_cell(x, y);
        let Some(sid) = self.active_tab_id.clone() else { return };
        let mut changed = false;
        if let Some(tab) = self.open_tabs.iter_mut().find(|t| t.server_id == sid) {
            if tab.mouse_reporting_active() {
                return;
            }
            tab.scroll_by(lines);
            let global = tab.viewport_to_global(row, col);
            if let Some((start, _)) = tab.selection {
                tab.selection = Some((start, global));
                tab.dirty = true;
                changed = true;
            }
        }
        if changed {
            self.refresh_active_terminal_ui();
        }
    }

    fn refresh_active_terminal_ui(&mut self) {
        let Some(win) = self.ui.upgrade() else { return };
        let Some(sid) = &self.active_tab_id else { return };
        if self.active_panel != "terminal" {
            return;
        }
        let Some(tab) = self.open_tabs.iter_mut().find(|t| &t.server_id == sid) else {
            return;
        };

        let conn_int = match tab.conn_state {
            TermConnState::Connecting => 0,
            TermConnState::Connected => 1,
            TermConnState::Failed => 2,
        };
        win.set_term_conn_state(conn_int);
        win.set_term_status_label(tab.status_message.clone().into());
        let search_count = if tab.search_query.is_empty() {
            String::new()
        } else if tab.search_matches.is_empty() {
            "0/0".to_string()
        } else {
            format!("{}/{}", tab.active_match_idx + 1, tab.search_matches.len())
        };
        win.set_term_search_count(search_count.into());

        let max_sb = tab.scrollback_len();
        let total_lines = (max_sb + tab.rows as usize).max(1) as f32;
        let visible_lines = (tab.rows as f32).max(1.0);
        let thumb_h = (visible_lines / total_lines).clamp(0.04, 1.0);
        let top_line = max_sb.saturating_sub(tab.scroll_offset) as f32;
        let thumb_y = ((top_line / total_lines) * (1.0 - thumb_h + (visible_lines / total_lines).min(1.0)))
            .clamp(0.0, 1.0 - thumb_h);

        win.set_term_is_scrolled(tab.scroll_offset > 0);
        win.set_term_scroll_info(
            if tab.scroll_offset > 0 {
                format!("{} lines up · Jump to bottom", tab.scroll_offset)
            } else {
                String::new()
            }
            .into(),
        );
        win.set_term_scroll_thumb_h(thumb_h);
        win.set_term_scroll_thumb_y(thumb_y);

        if tab.dirty {
            let img = tab.render_image(&mut self.term_font);
            win.set_term_image(img);
        }
    }

    // ── Command Playbook ─────────────────────────────────────────────────────

    fn reload_commands(&mut self, server_id: &str) {
        let list = self.db.list_commands(server_id).unwrap_or_default();
        self.commands.insert(server_id.to_string(), list);
        self.sync_playbook_ui();
    }

    fn sync_playbook_ui(&self) {
        let Some(win) = self.ui.upgrade() else { return };
        let Some(sid) = &self.active_tab_id else {
            win.set_playbook_rows(ModelRc::new(VecModel::default()));
            return;
        };
        let list = self.commands.get(sid).map(Vec::as_slice).unwrap_or(&[]);
        let parents: Vec<&CommandItem> = list.iter().filter(|c| c.parent_id.is_none()).collect();
        let mut rows = Vec::new();
        for p in parents {
            let children: Vec<&CommandItem> = list
                .iter()
                .filter(|c| c.parent_id.as_deref() == Some(&p.id))
                .collect();
            let collapsed = self.collapsed_cmd_groups.contains(&p.id);
            rows.push(CommandRow {
                id: p.id.clone().into(),
                parent_id: "".into(),
                is_group: true,
                label: p.label.clone().into(),
                script: "".into(),
                step_count: children.len() as i32,
                collapsed,
                can_move_up: false,
                can_move_down: false,
            });
            if !collapsed {
                let n = children.len();
                for (i, ch) in children.into_iter().enumerate() {
                    rows.push(CommandRow {
                        id: ch.id.clone().into(),
                        parent_id: p.id.clone().into(),
                        is_group: false,
                        label: ch.label.clone().into(),
                        script: ch.script.clone().into(),
                        step_count: 0,
                        collapsed: false,
                        can_move_up: i > 0,
                        can_move_down: i + 1 < n,
                    });
                }
            }
        }
        win.set_playbook_rows(ModelRc::new(VecModel::from(rows)));
    }

    // ── SFTP Helpers ─────────────────────────────────────────────────────────

    fn handle_async_event(&mut self, ev: AsyncEvent) {
        match ev {
            AsyncEvent::UnlockDone(res) => {
                if let Some(win) = self.ui.upgrade() {
                    win.set_unlock_busy(false);
                    match res {
                        Ok(()) => {
                            win.set_unlock_password("".into());
                            win.set_unlock_confirm("".into());
                            win.set_unlock_error("".into());
                            win.set_is_first_run(false);
                            win.set_is_unlocked(true);
                            self.reload_sidebar();
                            if let Some(mig_path) = default_migration_file(&self.db) {
                                win.set_has_electron_migration(true);
                                if self.servers.is_empty() {
                                    win.set_imp_file_path(mig_path.to_string_lossy().to_string().into());
                                    win.set_imp_password("".into());
                                    win.set_imp_error("".into());
                                    win.set_imp_busy(false);
                                    win.set_show_import_modal(true);
                                }
                            } else {
                                win.set_has_electron_migration(false);
                            }
                        }
                        Err(msg) => {
                            win.set_unlock_error(msg.into());
                        }
                    }
                }
            }
            AsyncEvent::ImportDone(res) => {
                if let Some(win) = self.ui.upgrade() {
                    win.set_imp_busy(false);
                    match res {
                        Ok(summary) => {
                            win.set_imp_password("".into());
                            win.set_imp_error("".into());
                            win.set_show_import_modal(false);
                            win.set_has_electron_migration(default_migration_file(&self.db).is_some());
                            let notice = if summary.undecryptable_servers.is_empty() {
                                format!(
                                    "✓ Imported {} servers, {} projects, {} commands",
                                    summary.servers, summary.projects, summary.commands
                                )
                            } else {
                                format!(
                                    "✓ Imported {} servers ({} need password: {})",
                                    summary.servers,
                                    summary.undecryptable_servers.len(),
                                    summary.undecryptable_servers.join(", ")
                                )
                            };
                            win.set_import_notice(notice.into());
                            self.reload_sidebar();

                            let ui_w = self.ui.clone();
                            let t = Timer::default();
                            t.start(TimerMode::SingleShot, Duration::from_secs(6), move || {
                                if let Some(w) = ui_w.upgrade() {
                                    w.set_import_notice("".into());
                                }
                            });
                            std::mem::forget(t);
                        }
                        Err(msg) => {
                            win.set_imp_error(msg.into());
                        }
                    }
                }
            }
            AsyncEvent::MappingStepLog { server_id, log } => {
                if let Some(st) = self.sftp_tabs.get_mut(&server_id) {
                    st.push_log(log);
                }
                if self.active_tab_id.as_deref() == Some(&server_id) {
                    self.sync_sftp_ui();
                }
            }
            AsyncEvent::MappingStepDone { server_id, step_id, logs } => {
                if let Some(st) = self.sftp_tabs.get_mut(&server_id) {
                    st.running_msteps.remove(&step_id);
                    for l in logs {
                        st.push_log(l);
                    }
                }
                if self.active_tab_id.as_deref() == Some(&server_id) {
                    self.sync_sftp_ui();
                }
            }
            AsyncEvent::SftpConnected { server_id, result } => {
                match result {
                    Ok(remote_home) => {
                        let local_home = if let Some(st) = self.sftp_tabs.get_mut(&server_id) {
                            st.status = 1;
                            st.error.clear();
                            st.remote_path = remote_home.clone();
                            st.push_log("SFTP connected".to_string());
                            Some(st.local_path.clone())
                        } else {
                            None
                        };
                        if let Some(lp) = local_home {
                            self.navigate_local(&server_id, lp);
                            self.navigate_remote(&server_id, remote_home);
                        }
                    }
                    Err(err) => {
                        if let Some(st) = self.sftp_tabs.get_mut(&server_id) {
                            st.status = 2;
                            st.error = err;
                        }
                    }
                }
                if self.active_tab_id.as_deref() == Some(&server_id) {
                    self.sync_sftp_ui();
                }
            }
            AsyncEvent::LocalListed { server_id, path, result } => {
                if let Some(st) = self.sftp_tabs.get_mut(&server_id) {
                    if st.local_path == path {
                        st.local_loading = false;
                        match result {
                            Ok(entries) => {
                                st.local_all = entries;
                                st.local_error.clear();
                            }
                            Err(e) => {
                                st.local_all.clear();
                                st.local_error = e;
                            }
                        }
                    }
                }
                if self.active_tab_id.as_deref() == Some(&server_id) {
                    self.sync_sftp_ui();
                }
            }
            AsyncEvent::RemoteListed { server_id, path, result } => {
                if let Some(st) = self.sftp_tabs.get_mut(&server_id) {
                    if normalize_posix_path(&st.remote_path) == normalize_posix_path(&path) {
                        st.remote_loading = false;
                        match result {
                            Ok(entries) => {
                                st.remote_selected
                                    .retain(|name| entries.iter().any(|e| &e.name == name));
                                st.remote_all = entries;
                                st.remote_error.clear();
                            }
                            Err(e) => {
                                st.remote_all.clear();
                                st.remote_selected.clear();
                                st.push_log(format!("⚠ {e}"));
                                st.remote_error = e;
                            }
                        }
                    }
                }
                if self.active_tab_id.as_deref() == Some(&server_id) {
                    self.sync_sftp_ui();
                }
            }
            AsyncEvent::LocalOpDone { server_id, path, log } => {
                if let Some(st) = self.sftp_tabs.get_mut(&server_id) {
                    st.push_log(log);
                }
                self.navigate_local(&server_id, path);
            }
            AsyncEvent::RemoteOpDone { server_id, path, log } => {
                if let Some(st) = self.sftp_tabs.get_mut(&server_id) {
                    st.push_log(log);
                }
                self.navigate_remote(&server_id, path);
            }
            AsyncEvent::TransferProgress { server_id, progress } => {
                if let Some(st) = self.sftp_tabs.get_mut(&server_id) {
                    st.progress_label = progress.file_name;
                    st.progress_stats = if progress.bytes_total > 0 {
                        if progress.count > 1 && progress.file_bytes > 0 {
                            let fpct = (progress.file_transferred * 100) / progress.file_bytes;
                            format!(
                                "{}/{} ({fpct}%) · {} / {}",
                                progress.index + 1,
                                progress.count,
                                fmt_bytes(progress.bytes_done),
                                fmt_bytes(progress.bytes_total)
                            )
                        } else {
                            format!(
                                "{}/{} · {} / {}",
                                progress.index + 1,
                                progress.count,
                                fmt_bytes(progress.bytes_done),
                                fmt_bytes(progress.bytes_total)
                            )
                        }
                    } else {
                        format!("{}/{}", progress.index + 1, progress.count)
                    };
                    st.progress_ratio = if progress.bytes_total > 0 {
                        (progress.bytes_done as f32 / progress.bytes_total as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                }
                if self.active_tab_id.as_deref() == Some(&server_id) {
                    self.sync_sftp_ui();
                }
            }
            AsyncEvent::TransferDone {
                server_id,
                is_upload,
                refresh_path,
                result,
            } => {
                if let Some(st) = self.sftp_tabs.get_mut(&server_id) {
                    st.transferring = false;
                    st.active_transfer_id = None;
                    st.progress_label.clear();
                    st.progress_stats.clear();
                    st.progress_ratio = 0.0;
                    match result {
                        Ok((done, true)) => {
                            let verb = if is_upload { "Upload" } else { "Download" };
                            st.push_log(format!("⚠ {verb} cancelled ({done} completed)"));
                        }
                        Ok((done, false)) => {
                            let verb = if is_upload { "Uploaded" } else { "Downloaded" };
                            st.push_log(format!(
                                "✓ {verb} {done} file{}",
                                if done == 1 { "" } else { "s" }
                            ));
                        }
                        Err(err) => {
                            let verb = if is_upload { "Upload" } else { "Download" };
                            st.push_log(format!("✗ {verb} failed: {err}"));
                        }
                    }
                }
                if is_upload {
                    self.navigate_remote(&server_id, refresh_path);
                } else {
                    self.navigate_local(&server_id, refresh_path);
                }
            }
            AsyncEvent::UpdateChecked { manual, result } => {
                let Some(win) = self.ui.upgrade() else { return };
                win.set_update_checking(false);
                match result {
                    Ok(Some(info)) => {
                        win.set_update_available(true);
                        win.set_update_latest_version(info.version.clone().into());
                        win.set_update_has_asset(info.asset_url.is_some());
                        win.set_update_notes(info.notes.clone().into());
                        win.set_update_error("".into());
                        win.set_update_status_msg(
                            format!("OpsDock v{} is available.", info.version).into(),
                        );
                        self.latest_update = Some(info);
                    }
                    Ok(None) => {
                        self.latest_update = None;
                        win.set_update_available(false);
                        win.set_update_has_asset(false);
                        if manual {
                            win.set_update_error("".into());
                            win.set_update_status_msg(
                                format!("You're up to date on OpsDock v{CURRENT_VERSION}.").into(),
                            );
                        }
                    }
                    Err(err) => {
                        if manual {
                            win.set_update_status_msg("".into());
                            win.set_update_error(err.into());
                        }
                    }
                }
            }
            AsyncEvent::UpdateInstallDone(result) => {
                let Some(win) = self.ui.upgrade() else { return };
                win.set_update_installing(false);
                match result {
                    Ok(InstallOutcome::Relaunching) => {
                        win.set_update_status_msg(
                            "Update installed! Restarting OpsDock...".into(),
                        );
                        let _ = slint::quit_event_loop();
                    }
                    Ok(InstallOutcome::DownloadedRevealInFinder { app_path }) => {
                        win.set_update_status_msg(
                            format!(
                                "Extracted to {} — drag OpsDock.app into /Applications.",
                                app_path.display()
                            )
                            .into(),
                        );
                    }
                    Err(err) => {
                        win.set_update_status_msg("".into());
                        win.set_update_error(err.into());
                    }
                }
            }
        }
    }

    fn ensure_sftp_connected(&mut self, server_id: &str) {
        if self.sftp_tabs.contains_key(server_id) {
            return;
        }
        let mut st = SftpTabState::new();
        st.mappings = self.db.list_sftp_mappings(server_id).unwrap_or_default();
        self.sftp_tabs.insert(server_id.to_string(), st);

        let sftp = self.sftp.clone();
        let sid = server_id.to_string();
        let tx = self.async_tx.clone();
        self.rt.spawn(async move {
            let result = sftp.connect(&sid).await;
            let _ = tx.send(AsyncEvent::SftpConnected {
                server_id: sid,
                result,
            });
        });
    }

    fn reconnect_sftp(&mut self, server_id: &str) {
        self.sftp_tabs.remove(server_id);
        let mut st = SftpTabState::new();
        st.mappings = self.db.list_sftp_mappings(server_id).unwrap_or_default();
        self.sftp_tabs.insert(server_id.to_string(), st);

        let sftp = self.sftp.clone();
        let sid = server_id.to_string();
        let tx = self.async_tx.clone();
        self.rt.spawn(async move {
            let result = sftp.reconnect(&sid).await;
            let _ = tx.send(AsyncEvent::SftpConnected {
                server_id: sid,
                result,
            });
        });
    }

    fn ensure_or_refresh_sftp(&mut self, server_id: &str) {
        if !self.sftp_tabs.contains_key(server_id) {
            self.ensure_sftp_connected(server_id);
            return;
        }
        let (remote_path, local_path) = {
            let Some(st) = self.sftp_tabs.get_mut(server_id) else {
                return;
            };
            if st.status != 1 {
                return;
            }
            let r = if !st.remote_loading {
                st.remote_loading = true;
                st.remote_error.clear();
                Some(st.remote_path.clone())
            } else {
                None
            };
            let l = if !st.local_loading {
                st.local_loading = true;
                st.local_error.clear();
                Some(st.local_path.clone())
            } else {
                None
            };
            (r, l)
        };

        if let Some(path) = remote_path {
            let sftp = self.sftp.clone();
            let sid = server_id.to_string();
            let tx = self.async_tx.clone();
            self.rt.spawn(async move {
                let result = sftp.list_remote(&sid, &path).await;
                let _ = tx.send(AsyncEvent::RemoteListed {
                    server_id: sid,
                    path,
                    result,
                });
            });
        }
        if let Some(path) = local_path {
            let sid = server_id.to_string();
            let tx = self.async_tx.clone();
            self.rt.spawn(async move {
                let result = list_local_dir(&path).await;
                let _ = tx.send(AsyncEvent::LocalListed {
                    server_id: sid,
                    path,
                    result,
                });
            });
        }
    }

    fn navigate_local(&mut self, server_id: &str, path: String) {
        if let Some(st) = self.sftp_tabs.get_mut(server_id) {
            st.local_path = path.clone();
            st.local_loading = true;
            st.local_error.clear();
            st.local_selected.clear();
            st.local_search.clear();
        }
        if self.active_tab_id.as_deref() == Some(server_id) {
            self.sync_sftp_ui();
        }
        let sid = server_id.to_string();
        let tx = self.async_tx.clone();
        self.rt.spawn(async move {
            let result = list_local_dir(&path).await;
            let _ = tx.send(AsyncEvent::LocalListed {
                server_id: sid,
                path,
                result,
            });
        });
    }

    fn navigate_remote(&mut self, server_id: &str, path: String) {
        if let Some(st) = self.sftp_tabs.get_mut(server_id) {
            if st.status != 1 {
                return;
            }
            st.remote_path = path.clone();
            st.remote_loading = true;
            st.remote_error.clear();
            st.remote_selected.clear();
            st.remote_search.clear();
        }
        if self.active_tab_id.as_deref() == Some(server_id) {
            self.sync_sftp_ui();
        }
        let sftp = self.sftp.clone();
        let sid = server_id.to_string();
        let tx = self.async_tx.clone();
        self.rt.spawn(async move {
            let result = sftp.list_remote(&sid, &path).await;
            let _ = tx.send(AsyncEvent::RemoteListed {
                server_id: sid,
                path,
                result,
            });
        });
    }

    fn start_upload(&mut self) {
        let Some(sid) = self.active_tab_id.clone() else { return };
        let (items, remote_path, transfer_id) = {
            let Some(st) = self.sftp_tabs.get_mut(&sid) else { return };
            if st.transferring || st.local_selected.is_empty() {
                return;
            }
            let items: Vec<(String, String)> = st
                .local_all
                .iter()
                .filter(|e| st.local_selected.contains(&e.name))
                .map(|e| {
                    (
                        join_posix(&st.local_path, &e.name),
                        join_posix(&st.remote_path, &e.name),
                    )
                })
                .collect();
            if items.is_empty() {
                return;
            }
            let tid = Uuid::new_v4().to_string();
            st.transferring = true;
            st.active_transfer_id = Some(tid.clone());
            st.progress_label = "Preparing upload...".to_string();
            st.progress_stats.clear();
            st.progress_ratio = 0.0;
            st.push_log(format!(
                "Uploading {} item{}...",
                items.len(),
                if items.len() == 1 { "" } else { "s" }
            ));
            (items, st.remote_path.clone(), tid)
        };
        self.sync_sftp_ui();

        let sftp = self.sftp.clone();
        let tx = self.async_tx.clone();
        let sid_c = sid.clone();
        self.rt.spawn(async move {
            let tx_prog = tx.clone();
            let sid_prog = sid_c.clone();
            let result = sftp
                .upload_batch(&sid_c, &transfer_id, items, move |progress| {
                    let _ = tx_prog.send(AsyncEvent::TransferProgress {
                        server_id: sid_prog.clone(),
                        progress,
                    });
                })
                .await;
            let _ = tx.send(AsyncEvent::TransferDone {
                server_id: sid_c,
                is_upload: true,
                refresh_path: remote_path,
                result,
            });
        });
    }

    fn start_download(&mut self) {
        let Some(sid) = self.active_tab_id.clone() else { return };
        let (items, local_path, transfer_id) = {
            let Some(st) = self.sftp_tabs.get_mut(&sid) else { return };
            if st.transferring || st.remote_selected.is_empty() {
                return;
            }
            let items: Vec<(String, String)> = st
                .remote_all
                .iter()
                .filter(|e| st.remote_selected.contains(&e.name))
                .map(|e| {
                    (
                        join_posix(&st.remote_path, &e.name),
                        join_posix(&st.local_path, &e.name),
                    )
                })
                .collect();
            if items.is_empty() {
                return;
            }
            let tid = Uuid::new_v4().to_string();
            st.transferring = true;
            st.active_transfer_id = Some(tid.clone());
            st.progress_label = "Preparing download...".to_string();
            st.progress_stats.clear();
            st.progress_ratio = 0.0;
            st.push_log(format!(
                "Downloading {} item{}...",
                items.len(),
                if items.len() == 1 { "" } else { "s" }
            ));
            (items, st.local_path.clone(), tid)
        };
        self.sync_sftp_ui();

        let sftp = self.sftp.clone();
        let tx = self.async_tx.clone();
        let sid_c = sid.clone();
        self.rt.spawn(async move {
            let tx_prog = tx.clone();
            let sid_prog = sid_c.clone();
            let result = sftp
                .download_batch(&sid_c, &transfer_id, items, move |progress| {
                    let _ = tx_prog.send(AsyncEvent::TransferProgress {
                        server_id: sid_prog.clone(),
                        progress,
                    });
                })
                .await;
            let _ = tx.send(AsyncEvent::TransferDone {
                server_id: sid_c,
                is_upload: false,
                refresh_path: local_path,
                result,
            });
        });
    }

    fn sync_sftp_ui(&self) {
        let Some(win) = self.ui.upgrade() else { return };
        let Some(sid) = &self.active_tab_id else { return };
        let Some(st) = self.sftp_tabs.get(sid) else { return };

        win.set_sftp_status(st.status);
        win.set_sftp_error(st.error.clone().into());

        // Mappings dropdown
        let mut map_names: Vec<SharedString> = vec!["— None —".into()];
        let mut active_idx = 0i32;
        let mut active_label = String::new();
        let mut active_local = String::new();
        for (i, m) in st.mappings.iter().enumerate() {
            map_names.push(m.label.clone().into());
            if st.active_mapping_id.as_deref() == Some(&m.id) {
                active_idx = (i + 1) as i32;
                active_label = m.label.clone();
                active_local = m.local_path.clone();
            }
        }
        win.set_mapping_names(ModelRc::new(VecModel::from(map_names)));
        win.set_active_mapping_idx(active_idx);
        win.set_has_active_mapping(st.active_mapping_id.is_some());
        win.set_active_mapping_label(active_label.into());
        win.set_active_mapping_local_path(active_local.into());

        // Local pane
        win.set_local_path(st.local_path.clone().into());
        win.set_local_loading(st.local_loading);
        win.set_local_error(st.local_error.clone().into());
        win.set_local_search(st.local_search.clone().into());
        let l_vis = visible_entries(&st.local_all, &st.local_search, st.local_sort);
        let l_rows: Vec<FileEntryData> = l_vis
            .iter()
            .map(|e| FileEntryData {
                name: e.name.clone().into(),
                is_dir: e.is_dir,
                size_text: if e.is_dir { "—".into() } else { fmt_bytes(e.size).into() },
                mtime_text: fmt_mtime(e.mtime).into(),
                selected: st.local_selected.contains(&e.name),
            })
            .collect();
        win.set_local_selected_count(st.local_selected.len() as i32);
        win.set_local_footer(
            format_footer(st.local_selected.len(), l_vis.len(), st.local_all.len()).into(),
        );
        win.set_local_entries(ModelRc::new(VecModel::from(l_rows)));

        // Remote pane
        win.set_remote_path(st.remote_path.clone().into());
        win.set_remote_loading(st.remote_loading);
        win.set_remote_error(st.remote_error.clone().into());
        win.set_remote_search(st.remote_search.clone().into());
        let r_vis = visible_entries(&st.remote_all, &st.remote_search, st.remote_sort);
        let r_rows: Vec<FileEntryData> = r_vis
            .iter()
            .map(|e| FileEntryData {
                name: e.name.clone().into(),
                is_dir: e.is_dir,
                size_text: if e.is_dir { "—".into() } else { fmt_bytes(e.size).into() },
                mtime_text: fmt_mtime(e.mtime).into(),
                selected: st.remote_selected.contains(&e.name),
            })
            .collect();
        win.set_remote_selected_count(st.remote_selected.len() as i32);
        win.set_remote_footer(
            format_footer(st.remote_selected.len(), r_vis.len(), st.remote_all.len()).into(),
        );
        win.set_remote_entries(ModelRc::new(VecModel::from(r_rows)));

        // Transfer + log
        win.set_sftp_transferring(st.transferring);
        win.set_sftp_progress_label(st.progress_label.clone().into());
        win.set_sftp_progress_stats(st.progress_stats.clone().into());
        win.set_sftp_progress_ratio(st.progress_ratio);
        win.set_sftp_log_text(st.logs.join("\n").into());

        // Mapping steps
        let m_parents: Vec<&MappingStep> = st
            .mapping_steps
            .iter()
            .filter(|s| s.parent_id.is_none())
            .collect();
        let mut m_rows = Vec::new();
        for p in m_parents {
            let children: Vec<&MappingStep> = st
                .mapping_steps
                .iter()
                .filter(|s| s.parent_id.as_deref() == Some(&p.id))
                .collect();
            let collapsed = st.collapsed_mstep_groups.contains(&p.id);
            m_rows.push(MappingStepRow {
                id: p.id.clone().into(),
                parent_id: "".into(),
                is_group: true,
                label: p.label.clone().into(),
                script: "".into(),
                exec_context: "local".into(),
                step_count: children.len() as i32,
                collapsed,
                running: false,
            });
            if !collapsed {
                for ch in children {
                    m_rows.push(MappingStepRow {
                        id: ch.id.clone().into(),
                        parent_id: p.id.clone().into(),
                        is_group: false,
                        label: ch.label.clone().into(),
                        script: ch.script.clone().into(),
                        exec_context: ch.exec_context.as_str().into(),
                        step_count: 0,
                        collapsed: false,
                        running: st.running_msteps.contains(&ch.id),
                    });
                }
            }
        }
        win.set_mapping_step_rows(ModelRc::new(VecModel::from(m_rows)));
    }

    // ── Confirm & Prompt Helpers ─────────────────────────────────────────────

    fn show_confirm(&mut self, title: &str, msg: &str, btn: &str, pending: PendingConfirm) {
        self.pending_confirm = Some(pending);
        if let Some(win) = self.ui.upgrade() {
            win.set_confirm_title(title.into());
            win.set_confirm_message(msg.into());
            win.set_confirm_btn_label(btn.into());
            win.set_show_confirm_modal(true);
        }
    }

    fn execute_confirm(&mut self, action: PendingConfirm) {
        match action {
            PendingConfirm::DeleteProject(id) => {
                if self.db.delete_project(&id).is_ok() {
                    self.reload_sidebar();
                }
            }
            PendingConfirm::DeleteServer(id) => {
                if self.db.delete_server(&id).is_ok() {
                    if self.open_tabs.iter().any(|t| t.server_id == id) {
                        self.close_tab(&id);
                    }
                    self.reload_sidebar();
                }
            }
            PendingConfirm::DeleteCommand(id) => {
                if let Some(sid) = self.active_tab_id.clone() {
                    if self.db.delete_command(&id).is_ok() {
                        self.reload_commands(&sid);
                    }
                }
            }
            PendingConfirm::DeleteMapping(id) => {
                if let Some(sid) = self.active_tab_id.clone() {
                    if self.db.delete_sftp_mapping(&id).is_ok() {
                        if let Some(st) = self.sftp_tabs.get_mut(&sid) {
                            st.mappings.retain(|m| m.id != id);
                            if st.active_mapping_id.as_deref() == Some(&id) {
                                st.active_mapping_id = None;
                                st.mapping_steps.clear();
                            }
                        }
                        self.sync_sftp_ui();
                    }
                }
            }
            PendingConfirm::DeleteMappingStep(id) => {
                if let Some(sid) = self.active_tab_id.clone() {
                    if self.db.delete_mapping_step(&id).is_ok() {
                        if let Some(st) = self.sftp_tabs.get_mut(&sid) {
                            if let Some(mid) = st.active_mapping_id.as_deref() {
                                st.mapping_steps = self.db.list_mapping_steps(mid).unwrap_or_default();
                            }
                        }
                        self.sync_sftp_ui();
                    }
                }
            }
            PendingConfirm::DeleteLocal(names) => {
                let Some(sid) = self.active_tab_id.clone() else { return };
                let Some(base) = self.sftp_tabs.get(&sid).map(|s| s.local_path.clone()) else { return };
                let tx = self.async_tx.clone();
                self.rt.spawn(async move {
                    let mut ok = 0;
                    for name in &names {
                        let p = join_posix(&base, name);
                        let res = if tokio::fs::metadata(&p).await.map(|m| m.is_dir()).unwrap_or(false) {
                            tokio::fs::remove_dir_all(&p).await
                        } else {
                            tokio::fs::remove_file(&p).await
                        };
                        if res.is_ok() {
                            ok += 1;
                        }
                    }
                    let _ = tx.send(AsyncEvent::LocalOpDone {
                        server_id: sid,
                        path: base,
                        log: format!("✓ Deleted {ok} local item(s)"),
                    });
                });
            }
            PendingConfirm::DeleteRemote(items) => {
                let Some(sid) = self.active_tab_id.clone() else { return };
                let Some(base) = self.sftp_tabs.get(&sid).map(|s| s.remote_path.clone()) else { return };
                let sftp = self.sftp.clone();
                let tx = self.async_tx.clone();
                self.rt.spawn(async move {
                    let mut ok = 0;
                    for (name, is_dir) in &items {
                        let p = join_posix(&base, name);
                        if sftp.delete_remote(&sid, &p, *is_dir).await.is_ok() {
                            ok += 1;
                        }
                    }
                    let _ = tx.send(AsyncEvent::RemoteOpDone {
                        server_id: sid,
                        path: base,
                        log: format!("✓ Deleted {ok} remote item(s)"),
                    });
                });
            }
        }
    }

    fn show_prompt(&mut self, title: &str, placeholder: &str, initial: &str, pending: PendingPrompt) {
        self.pending_prompt = Some(pending);
        if let Some(win) = self.ui.upgrade() {
            win.set_prompt_title(title.into());
            win.set_prompt_placeholder(placeholder.into());
            win.set_prompt_value(initial.into());
            win.set_show_prompt_modal(true);
        }
    }

    fn execute_prompt(&mut self, action: PendingPrompt, value: String) {
        let name = value.trim().to_string();
        if name.is_empty() {
            return;
        }
        let Some(sid) = self.active_tab_id.clone() else { return };
        let tx = self.async_tx.clone();
        match action {
            PendingPrompt::NewLocalFolder => {
                let Some(base) = self.sftp_tabs.get(&sid).map(|s| s.local_path.clone()) else { return };
                let target = join_posix(&base, &name);
                self.rt.spawn(async move {
                    let log = match tokio::fs::create_dir_all(&target).await {
                        Ok(()) => format!("✓ Created folder {name}"),
                        Err(e) => format!("✗ mkdir failed: {e}"),
                    };
                    let _ = tx.send(AsyncEvent::LocalOpDone {
                        server_id: sid,
                        path: base,
                        log,
                    });
                });
            }
            PendingPrompt::NewRemoteFolder => {
                let Some(base) = self.sftp_tabs.get(&sid).map(|s| s.remote_path.clone()) else { return };
                let target = join_posix(&base, &name);
                let sftp = self.sftp.clone();
                self.rt.spawn(async move {
                    let log = match sftp.mkdir_remote(&sid, &target).await {
                        Ok(()) => format!("✓ Created remote folder {name}"),
                        Err(e) => format!("✗ {e}"),
                    };
                    let _ = tx.send(AsyncEvent::RemoteOpDone {
                        server_id: sid,
                        path: base,
                        log,
                    });
                });
            }
            PendingPrompt::RenameLocal(old_name) => {
                if name == old_name { return; }
                let Some(base) = self.sftp_tabs.get(&sid).map(|s| s.local_path.clone()) else { return };
                let old_p = join_posix(&base, &old_name);
                let new_p = join_posix(&base, &name);
                self.rt.spawn(async move {
                    let log = match tokio::fs::rename(&old_p, &new_p).await {
                        Ok(()) => format!("✓ Renamed {old_name} → {name}"),
                        Err(e) => format!("✗ Rename failed: {e}"),
                    };
                    let _ = tx.send(AsyncEvent::LocalOpDone {
                        server_id: sid,
                        path: base,
                        log,
                    });
                });
            }
            PendingPrompt::RenameRemote(old_name) => {
                if name == old_name { return; }
                let Some(base) = self.sftp_tabs.get(&sid).map(|s| s.remote_path.clone()) else { return };
                let old_p = join_posix(&base, &old_name);
                let new_p = join_posix(&base, &name);
                let sftp = self.sftp.clone();
                self.rt.spawn(async move {
                    let log = match sftp.rename_remote(&sid, &old_p, &new_p).await {
                        Ok(()) => format!("✓ Renamed {old_name} → {name}"),
                        Err(e) => format!("✗ {e}"),
                    };
                    let _ = tx.send(AsyncEvent::RemoteOpDone {
                        server_id: sid,
                        path: base,
                        log,
                    });
                });
            }
        }
    }
}

fn visible_entries(entries: &[FileEntry], query: &str, sort: SortMode) -> Vec<FileEntry> {
    let q = query.trim().to_lowercase();
    let mut filtered: Vec<FileEntry> = if q.is_empty() {
        entries.to_vec()
    } else {
        entries
            .iter()
            .filter(|e| e.name.to_lowercase().contains(&q))
            .cloned()
            .collect()
    };

    filtered.sort_by(|a, b| {
        if a.is_dir != b.is_dir {
            return if a.is_dir {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            };
        }
        match sort {
            SortMode::DateDesc => {
                let c = b.mtime.cmp(&a.mtime);
                if c != std::cmp::Ordering::Equal {
                    return c;
                }
            }
            SortMode::DateAsc => {
                let c = a.mtime.cmp(&b.mtime);
                if c != std::cmp::Ordering::Equal {
                    return c;
                }
            }
            _ => {}
        }
        let name_cmp = a.name.to_lowercase().cmp(&b.name.to_lowercase());
        if sort == SortMode::NameDesc {
            name_cmp.reverse()
        } else {
            name_cmp
        }
    });
    filtered
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "—".to_string();
    }
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    if bytes < 1_048_576 {
        return format!("{:.1} KB", bytes as f64 / 1024.0);
    }
    if bytes < 1_073_741_824 {
        return format!("{:.1} MB", bytes as f64 / 1_048_576.0);
    }
    format!("{:.1} GB", bytes as f64 / 1_073_741_824.0)
}

fn fmt_mtime(mtime: i64) -> String {
    if mtime <= 0 {
        return String::new();
    }
    let Some(dt_utc): Option<DateTime<Utc>> = Utc.timestamp_opt(mtime, 0).single() else {
        return String::new();
    };
    let dt_local: DateTime<Local> = dt_utc.into();
    dt_local.format("%b %e, %y").to_string()
}

fn format_footer(selected: usize, visible: usize, total: usize) -> String {
    if selected > 0 {
        if visible != total {
            format!("{selected} selected · {visible} of {total} items")
        } else {
            format!("{selected} of {total} selected")
        }
    } else if visible != total {
        format!("{visible} of {total} items")
    } else {
        format!("{total} item{}", if total == 1 { "" } else { "s" })
    }
}
