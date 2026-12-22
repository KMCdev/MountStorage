#![windows_subsystem = "windows"]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use serde::{Deserialize, Serialize};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

mod providers;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CONFIG_FILE: &str = "mountstorage.json";
const LEGACY_CONFIG_FILE: &str = "gdrive_manager.json";
const LOG_FILE: &str = "manager.log";
const PS_LIST_MOUNTS: &str = "Get-CimInstance Win32_Process -Filter \"Name='rclone.exe'\" | ForEach-Object { $_.ProcessId.ToString() + '|' + $_.CommandLine }";
const HELPER_MARKER: &str = "[mountstorage-helper-v4]";
const LEGACY_HELPER_MARKER: &str = "[gdrive_manager-helper-v2]";
const CONFIG_VERSION: u32 = 2;
const SW_SHOW: i32 = 5;
const SW_RESTORE: i32 = 9;
const SHCNE_DRIVEREMOVED: i32 = 0x0000_0080;
const SHCNE_DRIVEADD: i32 = 0x0000_0100;
const SHCNF_PATHW: u32 = 0x0005;
const SHCNF_FLUSH: u32 = 0x1000;

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: *mut c_void,
        lpOperation: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShowCmd: i32,
    ) -> *mut c_void;
    fn SHChangeNotify(wEventId: i32, uFlags: u32, dwItem1: *const c_void, dwItem2: *const c_void);
}

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;

#[repr(C)]
#[allow(non_snake_case, dead_code)]
struct ProcessEntry32W {
    dwSize: u32,
    cntUsage: u32,
    th32ProcessID: u32,
    th32DefaultHeapID: usize,
    th32ModuleID: u32,
    cntThreads: u32,
    th32ParentProcessID: u32,
    pcPriClassBase: i32,
    dwFlags: u32,
    szExeFile: [u16; 260],
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLogicalDrives() -> u32;
    fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> isize;
    fn Process32FirstW(hSnapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(hSnapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
    fn LocalFree(hMem: *mut c_void) -> *mut c_void;
}

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
const SECRET_ENTROPY: &[u8] = b"MountStorage/oauth-preset/v1";

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        p_data_in: *const DataBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        p_data_in: *const DataBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn ShowWindow(hwnd: isize, nCmdShow: i32) -> i32;
    fn IsIconic(hwnd: isize) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
}

fn logical_drives_mask() -> u32 {
    unsafe { GetLogicalDrives() }
}

// Fast list of running rclone.exe PIDs (Toolhelp32 snapshot, no child process).
fn rclone_pids() -> Vec<u32> {
    let mut pids = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == 0 || snap == -1 {
            return pids;
        }
        let mut entry: ProcessEntry32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<ProcessEntry32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if name.eq_ignore_ascii_case("rclone.exe") {
                    pids.push(entry.th32ProcessID);
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    pids
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn drive_letter_index(raw: &str) -> Option<u32> {
    let trimmed = raw.trim().trim_end_matches(|c| c == ':' || c == '\\' || c == '/');
    let mut chars = trimmed.chars();
    let ch = chars.next()?;
    if chars.next().is_some() || !ch.is_ascii_alphabetic() {
        return None;
    }
    Some(ch.to_ascii_uppercase() as u32 - 'A' as u32)
}

fn drive_root_wide(raw: &str) -> Option<Vec<u16>> {
    let idx = drive_letter_index(raw)?;
    let letter = (b'A' + idx as u8) as char;
    Some(wide(&format!("{}:\\", letter)))
}

fn drive_letter_present(raw: &str) -> Option<bool> {
    let idx = drive_letter_index(raw)?;
    Some(logical_drives_mask() & (1u32 << idx) != 0)
}

fn wait_for_drive_present(raw: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match drive_letter_present(raw) {
            Some(true) => return true,
            None => return false,
            Some(false) => {}
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_drive_absent(raw: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match drive_letter_present(raw) {
            Some(true) => {}
            Some(false) | None => return true,
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn notify_drive_event(event: i32, raw: &str) {
    let Some(root) = drive_root_wide(raw) else {
        return;
    };
    unsafe {
        SHChangeNotify(
            event,
            SHCNF_PATHW | SHCNF_FLUSH,
            root.as_ptr() as *const c_void,
            std::ptr::null(),
        );
    }
}

fn notify_drive_added(raw: &str) {
    notify_drive_event(SHCNE_DRIVEADD, raw);
}

fn notify_drive_removed(raw: &str) {
    notify_drive_event(SHCNE_DRIVEREMOVED, raw);
}

fn notify_drive_removed_if_absent(raw: &str) {
    if drive_letter_present(raw) == Some(false) {
        notify_drive_removed(raw);
    }
}

fn notify_drive_removed_after_stop(raw: &str) {
    if wait_for_drive_absent(raw, Duration::from_secs(2)) {
        notify_drive_removed_if_absent(raw);
    }
}

fn notify_drive_added_when_present(raw: &str) {
    if wait_for_drive_present(raw, Duration::from_secs(2)) {
        notify_drive_added(raw);
    }
}

fn shell_open(target: &str) -> bool {
    let op = wide("open");
    let file = wide(target);
    unsafe {
        let h = ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        );
        (h as isize) > 32
    }
}

// ---------------------------------------------------------------- config

#[derive(Clone, Serialize, Deserialize)]
struct Config {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    accounts: Vec<Account>,
    #[serde(default)]
    rclone_path: Option<String>,
    /// When true, clicking the window X exits the app instead of hiding to the tray.
    #[serde(default)]
    disable_close_to_tray: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct Account {
    #[serde(default = "default_backend")]
    backend: String,
    #[serde(default = "default_provider_label")]
    provider_label: String,
    #[serde(default = "default_auth")]
    auth: String,
    #[serde(default)]
    remote: String,
    #[serde(default)]
    drive_letter: String,
    #[serde(default = "default_volume")]
    volume_name: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    task_name: String,
    #[serde(default)]
    vfs_cache: bool,
}

fn default_volume() -> String {
    "Google Drive".to_string()
}

fn default_backend() -> String {
    "drive".to_string()
}

fn default_provider_label() -> String {
    "Google Drive".to_string()
}

fn default_auth() -> String {
    "oauth".to_string()
}

impl Account {
    fn new_drive(remote: String, drive_letter: String, volume: String, enabled: bool, task_name: String) -> Account {
        Account {
            backend: default_backend(),
            provider_label: default_provider_label(),
            auth: default_auth(),
            remote,
            drive_letter,
            volume_name: volume,
            enabled,
            task_name,
            vfs_cache: false,
        }
    }

    fn vfs_cache_mode(&self) -> &'static str {
        if self.vfs_cache { "full" } else { "off" }
    }

    fn task_name(&self) -> String {
        let stored = self.task_name.trim();
        if stored.is_empty() {
            format!("Rclone Mount {}", self.remote)
        } else {
            stored.to_string()
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            version: CONFIG_VERSION,
            accounts: Vec::new(),
            rclone_path: None,
            disable_close_to_tray: false,
        }
    }
}

fn base_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn config_path() -> PathBuf {
    base_dir().join(CONFIG_FILE)
}

fn legacy_config_path() -> PathBuf {
    base_dir().join(LEGACY_CONFIG_FILE)
}

fn bundled_rclone_path() -> Option<String> {
    let p = base_dir().join("bin").join("rclone.exe");
    if p.is_file() {
        Some(p.to_string_lossy().to_string())
    } else {
        None
    }
}

fn seed_config() -> Config {
    Config {
        version: CONFIG_VERSION,
        accounts: vec![Account::new_drive(
            "gdrive".to_string(),
            "G".to_string(),
            "Google Drive".to_string(),
            true,
            "Rclone Google Drive Mount".to_string(),
        )],
        rclone_path: None,
        disable_close_to_tray: false,
    }
}

fn save_config(cfg: &Config) -> io::Result<()> {
    let mut to_save = cfg.clone();
    to_save.version = CONFIG_VERSION;
    let text = serde_json::to_string_pretty(&to_save)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let final_path = config_path();
    let tmp_path = final_path.with_file_name(format!("{}.tmp", CONFIG_FILE));
    let write_res = (|| -> io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(text.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    match fs::rename(&tmp_path, &final_path) {
        Ok(()) => Ok(()),
        Err(rename_err) => {
            // std::fs::rename uses MoveFileExW(MOVEFILE_REPLACE_EXISTING) on Windows.
            // If a filesystem or transient sharing conflict rejects replacing the
            // destination, fall back to remove-then-rename instead of leaving the tmp file.
            match fs::remove_file(&final_path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "could not replace {} after rename failed ({}): {}",
                            final_path.display(),
                            rename_err,
                            e
                        ),
                    ));
                }
            }
            match fs::rename(&tmp_path, &final_path) {
                Ok(()) => Ok(()),
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    Err(e)
                }
            }
        }
    }
}

fn load_config() -> Config {
    if let Ok(text) = fs::read_to_string(config_path()) {
        if let Ok(mut cfg) = serde_json::from_str::<Config>(&text) {
            let migrated = cfg.version != CONFIG_VERSION;
            if migrated {
                cfg.version = CONFIG_VERSION;
                let _ = save_config(&cfg);
            }
            return cfg;
        }
    }

    // Missing/unreadable current config: try the legacy gdrive_manager.json.
    let mut cfg = match fs::read_to_string(legacy_config_path()) {
        Ok(text) => serde_json::from_str::<Config>(&text).unwrap_or_else(|_| seed_config()),
        Err(_) => seed_config(),
    };
    cfg.version = CONFIG_VERSION;
    // A legacy config always migrates to the bundled rclone-extra binary.
    if let Some(bundled) = bundled_rclone_path() {
        cfg.rclone_path = Some(bundled);
    }
    let _ = save_config(&cfg);
    cfg
}

// ---------------------------------------------------------------- OAuth presets

const PRESETS_FILE: &str = "mountstorage_oauth_presets.json";
const LEGACY_PRESETS_FILE: &str = "gdrive_oauth_presets.json";
const SECRET_PREFIX: &str = "enc:v1:";

/// Protect a secret with Windows DPAPI (current-user scope, extra entropy).
fn dpapi_protect(plain: &[u8]) -> Option<Vec<u8>> {
    if plain.is_empty() {
        return None;
    }
    let entropy = DataBlob {
        cb_data: SECRET_ENTROPY.len() as u32,
        pb_data: SECRET_ENTROPY.as_ptr() as *mut u8,
    };
    let input = DataBlob {
        cb_data: plain.len() as u32,
        pb_data: plain.as_ptr() as *mut u8,
    };
    let mut out = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            &entropy,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 || out.pb_data.is_null() {
        return None;
    }
    let blob = unsafe {
        let slice = if out.cb_data == 0 {
            &[][..]
        } else {
            std::slice::from_raw_parts(out.pb_data, out.cb_data as usize)
        };
        let v = slice.to_vec();
        LocalFree(out.pb_data as *mut c_void);
        v
    };
    if blob.is_empty() {
        None
    } else {
        Some(blob)
    }
}

/// Reverse `dpapi_protect`. Returns None when the blob is not for this user
/// or was not produced with the same entropy.
fn dpapi_unprotect(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.is_empty() {
        return None;
    }
    let entropy = DataBlob {
        cb_data: SECRET_ENTROPY.len() as u32,
        pb_data: SECRET_ENTROPY.as_ptr() as *mut u8,
    };
    let input = DataBlob {
        cb_data: blob.len() as u32,
        pb_data: blob.as_ptr() as *mut u8,
    };
    let mut out = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            &entropy,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 || out.pb_data.is_null() {
        return None;
    }
    let plain = unsafe {
        let slice = if out.cb_data == 0 {
            &[][..]
        } else {
            std::slice::from_raw_parts(out.pb_data, out.cb_data as usize)
        };
        let v = slice.to_vec();
        LocalFree(out.pb_data as *mut c_void);
        v
    };
    Some(plain)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

/// Encode a preset secret for disk: blank stays blank, everything else is
/// DPAPI-protected and hex-encoded behind `enc:v1:`.
fn encrypt_secret_field(plain: &str) -> Option<String> {
    let trimmed = plain.trim();
    if trimmed.is_empty() {
        return Some(String::new());
    }
    dpapi_protect(trimmed.as_bytes())
        .map(|blob| format!("{}{}", SECRET_PREFIX, hex_encode(&blob)))
}

/// Decode a preset secret read from disk. Legacy plaintext values pass
/// through unchanged (and are re-encrypted on the next save); prefixed values
/// must decrypt, otherwise None.
fn decrypt_secret_field(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return Some(String::new());
    }
    let Some(hex) = raw.strip_prefix(SECRET_PREFIX) else {
        return Some(raw.to_string());
    };
    let blob = hex_decode(hex)?;
    let plain = dpapi_unprotect(&blob)?;
    String::from_utf8(plain).ok()
}

fn default_preset_backend() -> String {
    "drive".to_string()
}

#[derive(Clone, Serialize, Deserialize)]
struct OAuthPreset {
    #[serde(default)]
    name: String,
    #[serde(default = "default_preset_backend")]
    backend: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: String,
}

impl Default for OAuthPreset {
    fn default() -> Self {
        OAuthPreset {
            name: String::new(),
            backend: default_preset_backend(),
            client_id: String::new(),
            client_secret: String::new(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct PresetFile {
    #[serde(default)]
    presets: Vec<OAuthPreset>,
}

fn presets_path() -> PathBuf {
    base_dir().join(PRESETS_FILE)
}

fn legacy_presets_path() -> PathBuf {
    base_dir().join(LEGACY_PRESETS_FILE)
}

struct ParsedPresets {
    presets: Vec<OAuthPreset>,
    had_plaintext: bool,
    decrypt_failures: usize,
}

/// Parse the presets file, decrypting `enc:v1:` client secrets and flagging
/// legacy plaintext values for rewrite. Undecryptable secrets become empty.
fn parse_presets_report(text: &str) -> ParsedPresets {
    let stored = serde_json::from_str::<PresetFile>(text)
        .map(|f| f.presets)
        .unwrap_or_default();
    let mut presets = Vec::with_capacity(stored.len());
    let mut had_plaintext = false;
    let mut decrypt_failures = 0usize;
    for mut p in stored {
        if p.backend.trim().is_empty() {
            p.backend = default_preset_backend();
        }
        if p.client_secret.is_empty() {
            // Nothing stored for this preset.
        } else if p.client_secret.starts_with(SECRET_PREFIX) {
            match decrypt_secret_field(&p.client_secret) {
                Some(plain) => p.client_secret = plain,
                None => {
                    p.client_secret = String::new();
                    decrypt_failures += 1;
                }
            }
        } else {
            had_plaintext = true;
        }
        presets.push(p);
    }
    ParsedPresets {
        presets,
        had_plaintext,
        decrypt_failures,
    }
}

#[cfg(test)]
fn parse_presets(text: &str) -> Vec<OAuthPreset> {
    parse_presets_report(text).presets
}

fn report_preset_decrypt_failures(count: usize) {
    if count > 0 {
        log_lines(
            "presets: warning",
            &[format!(
                "Could not decrypt {} preset client secret(s); re-enter them.",
                count
            )],
        );
    }
}

// Missing or unreadable file is a normal empty state; load never creates it.
// Legacy plaintext secrets are rewritten encrypted on load, and the legacy
// gdrive_oauth_presets.json is migrated once and then removed.
fn load_presets() -> Vec<OAuthPreset> {
    if let Ok(text) = fs::read_to_string(presets_path()) {
        let report = parse_presets_report(&text);
        report_preset_decrypt_failures(report.decrypt_failures);
        if report.had_plaintext {
            let _ = save_presets(&report.presets);
        }
        return report.presets;
    }
    match fs::read_to_string(legacy_presets_path()) {
        Ok(text) => {
            let report = parse_presets_report(&text);
            report_preset_decrypt_failures(report.decrypt_failures);
            let presets = report.presets;
            if save_presets(&presets).is_ok() {
                let _ = fs::remove_file(legacy_presets_path());
            }
            presets
        }
        Err(_) => Vec::new(),
    }
}

/// Serialize presets for disk with every non-empty `client_secret` encrypted.
/// `client_id` stays plaintext (it is not a secret).
fn serialize_presets(presets: &[OAuthPreset]) -> Result<String, String> {
    let mut on_disk = Vec::with_capacity(presets.len());
    for p in presets {
        let secret = encrypt_secret_field(&p.client_secret)
            .ok_or_else(|| "Could not encrypt client secret.".to_string())?;
        on_disk.push(OAuthPreset {
            name: p.name.clone(),
            backend: p.backend.clone(),
            client_id: p.client_id.clone(),
            client_secret: secret,
        });
    }
    let file = PresetFile { presets: on_disk };
    serde_json::to_string_pretty(&file).map_err(|e| e.to_string())
}

fn save_presets(presets: &[OAuthPreset]) -> io::Result<()> {
    // Fail closed: never write the file if a secret could not be encrypted.
    let text = serialize_presets(presets)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let final_path = presets_path();
    let tmp_path = final_path.with_file_name(format!("{}.tmp", PRESETS_FILE));
    let write_res = (|| -> io::Result<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(text.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    match fs::rename(&tmp_path, &final_path) {
        Ok(()) => Ok(()),
        Err(rename_err) => {
            match fs::remove_file(&final_path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "could not replace {} after rename failed ({}): {}",
                            final_path.display(),
                            rename_err,
                            e
                        ),
                    ));
                }
            }
            match fs::rename(&tmp_path, &final_path) {
                Ok(()) => Ok(()),
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    Err(e)
                }
            }
        }
    }
}

fn find_preset<'a>(presets: &'a [OAuthPreset], backend: &str, name: &str) -> Option<&'a OAuthPreset> {
    let name = name.trim();
    let backend = backend.trim();
    if name.is_empty() {
        return None;
    }
    presets.iter().find(|p| {
        p.backend.trim().eq_ignore_ascii_case(backend) && p.name.trim().eq_ignore_ascii_case(name)
    })
}

fn upsert_preset(
    presets: &mut Vec<OAuthPreset>,
    backend: &str,
    name: &str,
    client_id: &str,
    client_secret: &str,
) -> Result<(), String> {
    let backend = backend.trim();
    let name = name.trim();
    let client_id = client_id.trim();
    let client_secret = client_secret.trim();
    if name.is_empty() {
        return Err("Preset name is required.".to_string());
    }
    if name.eq_ignore_ascii_case("None") {
        return Err("Preset name 'None' is reserved.".to_string());
    }
    if client_id.is_empty() {
        return Err("Client ID is required to save a preset.".to_string());
    }
    if let Some(existing) = presets.iter_mut().find(|p| {
        p.backend.trim().eq_ignore_ascii_case(backend) && p.name.trim().eq_ignore_ascii_case(name)
    }) {
        existing.name = name.to_string();
        existing.client_id = client_id.to_string();
        existing.client_secret = client_secret.to_string();
    } else {
        presets.push(OAuthPreset {
            name: name.to_string(),
            backend: backend.to_string(),
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
        });
    }
    Ok(())
}

fn remove_preset(presets: &mut Vec<OAuthPreset>, backend: &str, name: &str) -> bool {
    let name = name.trim();
    let backend = backend.trim();
    if name.is_empty() {
        return false;
    }
    let before = presets.len();
    presets.retain(|p| {
        !(p.backend.trim().eq_ignore_ascii_case(backend) && p.name.trim().eq_ignore_ascii_case(name))
    });
    presets.len() != before
}

fn find_account<'a>(cfg: &'a Config, remote: &str) -> Option<&'a Account> {
    cfg.accounts
        .iter()
        .find(|a| a.remote == remote)
        .or_else(|| cfg.accounts.iter().find(|a| a.remote.eq_ignore_ascii_case(remote)))
}

fn find_account_mut<'a>(cfg: &'a mut Config, remote: &str) -> Option<&'a mut Account> {
    let pos = cfg
        .accounts
        .iter()
        .position(|a| a.remote == remote)
        .or_else(|| {
            cfg.accounts
                .iter()
                .position(|a| a.remote.eq_ignore_ascii_case(remote))
        })?;
    cfg.accounts.get_mut(pos)
}

fn resolve_rclone(cfg: &Config) -> Option<String> {
    if let Some(bundled) = bundled_rclone_path() {
        return Some(bundled);
    }
    let local = base_dir().join("rclone.exe");
    if local.is_file() {
        return Some(local.to_string_lossy().to_string());
    }
    if let Some(p) = cfg.rclone_path.as_deref() {
        if Path::new(p).is_file() {
            return Some(p.to_string());
        }
    }
    if let Ok(out) = run_hidden("where.exe", &["rclone"]) {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let line = line.trim();
                if !line.is_empty() && Path::new(line).is_file() {
                    return Some(line.to_string());
                }
            }
        }
    }
    let mut cands: Vec<PathBuf> = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        cands.push(PathBuf::from(local).join("Microsoft\\WinGet\\Links\\rclone.exe"));
    }
    cands.push(PathBuf::from("C:\\Program Files\\rclone\\rclone.exe"));
    if let Ok(profile) = std::env::var("USERPROFILE") {
        cands.push(PathBuf::from(profile).join("scoop\\shims\\rclone.exe"));
    }
    for c in cands {
        if c.is_file() {
            return Some(c.to_string_lossy().to_string());
        }
    }
    None
}

fn ensure_rclone_in_config(cfg: &mut Config) -> Option<String> {
    let resolved = resolve_rclone(cfg);
    if resolved != cfg.rclone_path {
        cfg.rclone_path = resolved.clone();
        let _ = save_config(cfg);
    }
    resolved
}

// ---------------------------------------------------------------- process helpers

fn run_hidden(program: &str, args: &[&str]) -> io::Result<Output> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

fn run_hidden_owned(program: &str, args: &[String]) -> io::Result<Output> {
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    run_hidden(program, &refs)
}

/// Raw stdout + stderr lines without logging or leaking them.
fn output_text(out: &Output) -> String {
    let so = String::from_utf8_lossy(&out.stdout);
    let se = String::from_utf8_lossy(&out.stderr);
    format!("{}\n{}", so, se)
}

fn combined_output(out: &Output) -> String {
    let so = String::from_utf8_lossy(&out.stdout);
    let se = String::from_utf8_lossy(&out.stderr);
    let mut s = String::new();
    for part in [so.trim(), se.trim()] {
        if !part.is_empty() {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(part);
        }
    }
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() > 300 {
        format!("{}...", s.chars().take(300).collect::<String>())
    } else {
        s
    }
}

fn utc_now_string() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mth = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mth <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z",
        yr,
        mth,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn log_lines(tag: &str, lines: &[String]) {
    let mut s = format!("[{}] {}\r\n", utc_now_string(), tag);
    for l in lines {
        s.push_str(l);
        s.push_str("\r\n");
    }
    let path = base_dir().join(LOG_FILE);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(s.as_bytes());
    }
}

fn list_rclone_mounts() -> Vec<(u32, String)> {
    let mut result = Vec::new();
    let out = match run_hidden(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", PS_LIST_MOUNTS],
    ) {
        Ok(o) => o,
        Err(_) => return result,
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if let Some((pid_s, cmd)) = line.split_once('|') {
            if let Ok(pid) = pid_s.trim().parse::<u32>() {
                result.push((pid, cmd.to_string()));
            }
        }
    }
    result
}

fn pids_for_remote(mounts: &[(u32, String)], remote: &str) -> Vec<u32> {
    let needle = format!("mount {}:", remote);
    mounts
        .iter()
        .filter(|(_, cmd)| cmd.contains(&needle))
        .map(|(pid, _)| *pid)
        .collect()
}

fn pid_for_remote(mounts: &[(u32, String)], remote: &str) -> Option<u32> {
    pids_for_remote(mounts, remote).into_iter().next()
}

fn status_text(mounts: &[(u32, String)], remote: &str) -> String {
    match pid_for_remote(mounts, remote) {
        Some(pid) => format!("Running (PID {})", pid),
        None => "Stopped".to_string(),
    }
}

// ---------------------------------------------------------------- scheduled tasks

fn task_exists(name: &str) -> bool {
    match run_hidden("schtasks", &["/Query", "/TN", name]) {
        Ok(o) => o.status.success(),
        Err(_) => false,
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        if let Some(after) = tail.strip_prefix("&amp;") {
            out.push('&');
            rest = after;
        } else if let Some(after) = tail.strip_prefix("&lt;") {
            out.push('<');
            rest = after;
        } else if let Some(after) = tail.strip_prefix("&gt;") {
            out.push('>');
            rest = after;
        } else if let Some(after) = tail.strip_prefix("&quot;") {
            out.push('"');
            rest = after;
        } else if let Some(after) = tail.strip_prefix("&apos;") {
            out.push('\'');
            rest = after;
        } else {
            out.push('&');
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    out
}

fn effective_volume(acc: &Account) -> String {
    let mut volume = acc.volume_name.trim().to_string();
    if volume.is_empty() {
        volume = "Google Drive".to_string();
    }
    volume.replace('"', "'")
}

fn task_xml(acc: &Account, rclone: &str, exe: &str) -> String {
    let user = format!(
        "{}\\{}",
        std::env::var("USERDOMAIN").unwrap_or_default(),
        std::env::var("USERNAME").unwrap_or_default()
    );
    let volume = effective_volume(acc);
    let args = format!(
        "--mount-helper \"{}\" mount {}: {}: --vfs-cache-mode {} --links --volname \"{}\" --no-console",
        rclone, acc.remote, acc.drive_letter, acc.vfs_cache_mode(), volume
    );
    let cmd_x = xml_escape(exe);
    let args_x = xml_escape(&args);
    let user_x = xml_escape(&user);
    let desc_x = xml_escape(HELPER_MARKER);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{desc_x}</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user_x}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user_x}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <Duration>PT10M</Duration>
      <WaitTimeout>PT1H</WaitTimeout>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd_x}</Command>
      <Arguments>{args_x}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

fn decode_task_output(bytes: &[u8]) -> String {
    let nul_count = bytes.iter().filter(|&&b| b == 0).count();
    if bytes.len() >= 2 && nul_count * 4 >= bytes.len() {
        let body = bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes);
        let units: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let body = bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .or_else(|| bytes.strip_prefix(&[0xFF, 0xFE]))
        .unwrap_or(bytes);
    String::from_utf8_lossy(body).into_owned()
}

fn task_xml_is_helper(xml: &str, exe: &str, rclone: &str) -> bool {
    let hay = xml.to_ascii_lowercase();
    let marker_l = HELPER_MARKER.to_ascii_lowercase();
    let legacy_l = LEGACY_HELPER_MARKER.to_ascii_lowercase();
    if hay.contains(&legacy_l) && !hay.contains(&marker_l) {
        // gdrive_manager v2 helper tasks are recreated with the new helper.
        return false;
    }
    let exe_l = exe.to_ascii_lowercase();
    let exe_x = xml_escape(exe).to_ascii_lowercase();
    let rclone_l = rclone.to_ascii_lowercase();
    let rclone_x = xml_escape(rclone).to_ascii_lowercase();
    hay.contains("--mount-helper")
        && hay.contains(&marker_l)
        && (hay.contains(&exe_l) || hay.contains(&exe_x))
        && (hay.contains(&rclone_l) || hay.contains(&rclone_x))
}

fn task_xml_cache_mode(xml: &str) -> Option<String> {
    let needle = "--vfs-cache-mode";
    let start = xml.find(needle)? + needle.len();
    let rest = xml[start..].trim_start();
    let mode: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '<')
        .collect();
    if mode.is_empty() { None } else { Some(mode.to_ascii_lowercase()) }
}

fn task_xml_drive_letter(xml: &str, remote: &str) -> Option<String> {
    let hay = xml.to_ascii_lowercase();
    let needle = format!("mount {}:", remote.to_ascii_lowercase());
    let start = hay.find(&needle)? + needle.len();
    let rest = xml[start..].trim_start();
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    if token.is_empty() {
        None
    } else {
        Some(token.to_ascii_uppercase())
    }
}

fn task_xml_volume(xml: &str) -> Option<String> {
    let needle = "--volname ";
    let start = xml.find(needle)? + needle.len();
    let rest = xml[start..].trim_start();
    let (open, close) = if rest.starts_with("&quot;") {
        ("&quot;", "&quot;")
    } else if rest.starts_with('"') {
        ("\"", "\"")
    } else {
        return None;
    };
    let body = rest.strip_prefix(open)?;
    let end = body.find(close)?;
    Some(xml_unescape(&body[..end]).trim().to_string())
}

fn task_xml_matches(xml: &str, acc: &Account, exe: &str, rclone: &str) -> bool {
    let letter = acc.drive_letter.trim().to_ascii_uppercase();
    let volume = effective_volume(acc);
    task_xml_is_helper(xml, exe, rclone)
        && task_xml_cache_mode(xml).as_deref() == Some(acc.vfs_cache_mode())
        && task_xml_drive_letter(xml, &acc.remote).as_deref() == Some(letter.as_str())
        && task_xml_volume(xml).as_deref() == Some(volume.as_str())
}

fn ensure_task(acc: &Account, rclone: &str) -> Result<(), String> {
    let task = acc.task_name();
    let exe = std::env::current_exe()
        .map_err(|e| format!("Could not locate current executable: {}", e))?
        .to_string_lossy()
        .to_string();
    if task_exists(&task) {
        let valid = run_hidden("schtasks", &["/Query", "/TN", &task, "/XML"])
            .ok()
            .filter(|o| o.status.success())
            .map(|o| task_xml_matches(&decode_task_output(&o.stdout), acc, &exe, rclone))
            .unwrap_or(false);
        if valid {
            return Ok(());
        }
        log_lines(
            "task: migrate",
            &[format!("'{}': recreating with mount helper", task)],
        );
        let _ = run_hidden("schtasks", &["/End", "/TN", &task]);
        let orphan_pids = pids_for_remote(&list_rclone_mounts(), &acc.remote);
        for pid in &orphan_pids {
            let _ = run_hidden("taskkill", &["/PID", &pid.to_string(), "/F"]);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let alive = rclone_pids();
            if !orphan_pids.iter().any(|pid| alive.contains(pid)) {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        notify_drive_removed_after_stop(&acc.drive_letter);
    }
    let xml = task_xml(acc, rclone, &exe);
    let path = std::env::temp_dir().join(format!("mountstorage_task_{}.xml", std::process::id()));
    let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
    for u in xml.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&path, &bytes).map_err(|e| format!("Could not write temporary task XML: {}", e))?;
    let path_s = path.to_string_lossy().to_string();
    let out = run_hidden("schtasks", &["/Create", "/TN", &task, "/XML", &path_s, "/F"]);
    let _ = fs::remove_file(&path);
    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!(
            "schtasks /Create failed for '{}': {}",
            task,
            combined_output(&o)
        )),
        Err(e) => Err(format!("Could not run schtasks: {}", e)),
    }
}

fn set_task_enabled(name: &str, enabled: bool) -> Result<(), String> {
    let flag = if enabled { "/ENABLE" } else { "/DISABLE" };
    match run_hidden("schtasks", &["/Change", "/TN", name, flag]) {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!(
            "schtasks /Change {} failed for '{}': {}",
            flag,
            name,
            combined_output(&o)
        )),
        Err(e) => Err(format!("Could not run schtasks: {}", e)),
    }
}

fn sync_tasks(cfg: &Config) -> Vec<String> {
    let mut errs = Vec::new();
    let Some(rclone) = cfg
        .rclone_path
        .clone()
        .filter(|p| Path::new(p).is_file())
        .or_else(|| resolve_rclone(cfg))
    else {
        errs.push("rclone.exe not found (PATH, WinGet Links, Program Files\\rclone, scoop shims)".to_string());
        return errs;
    };
    for acc in &cfg.accounts {
        let task = acc.task_name();
        if let Err(e) = ensure_task(acc, &rclone) {
            errs.push(format!("{}: {}", task, e));
            continue;
        }
        if let Err(e) = set_task_enabled(&task, acc.enabled) {
            errs.push(format!("{}: {}", task, e));
        }
    }
    errs
}

// ---------------------------------------------------------------- mount control

fn cancel_requested(cancel: Option<&AtomicBool>) -> bool {
    cancel
        .map(|c| c.load(Ordering::SeqCst))
        .unwrap_or(false)
}

fn start_mount(
    cfg: &Config,
    remote: &str,
    cancel: Option<&AtomicBool>,
) -> Result<String, String> {
    if cancel_requested(cancel) {
        return Err("cancelled".to_string());
    }
    let acc = find_account(cfg, remote).ok_or_else(|| format!("Account '{}' not found in config.", remote))?;
    let rclone = cfg
        .rclone_path
        .clone()
        .filter(|p| Path::new(p).is_file())
        .or_else(|| resolve_rclone(cfg))
        .ok_or_else(|| "rclone.exe was not found (PATH, WinGet Links, Program Files\\rclone, scoop shims).".to_string())?;
    let task = acc.task_name();
    ensure_task(acc, &rclone)?;
    if cancel_requested(cancel) {
        return Err("cancelled".to_string());
    }
    set_task_enabled(&task, true)?;

    let result = (|| -> Result<String, String> {
        if cancel_requested(cancel) {
            return Err("cancelled".to_string());
        }
        if let Some(pid) = pid_for_remote(&list_rclone_mounts(), &acc.remote) {
            notify_drive_added_when_present(&acc.drive_letter);
            return Ok(format!("Running (PID {})", pid));
        }

        let before = rclone_pids();
        let try_run = || -> bool {
            if cancel_requested(cancel) {
                return false;
            }
            run_hidden("schtasks", &["/Run", "/TN", &task])
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        let mut started = try_run();
        if cancel_requested(cancel) {
            return Err("cancelled".to_string());
        }
        if !started {
            let _ = run_hidden("schtasks", &["/End", "/TN", &task]);
            let mounts = list_rclone_mounts();
            for pid in pids_for_remote(&mounts, &acc.remote) {
                let _ = run_hidden("taskkill", &["/PID", &pid.to_string(), "/F"]);
            }
            std::thread::sleep(Duration::from_millis(600));
            if cancel_requested(cancel) {
                return Err("cancelled".to_string());
            }
            started = try_run();
            if cancel_requested(cancel) {
                return Err("cancelled".to_string());
            }
        }
        if !started {
            notify_drive_removed_after_stop(&acc.drive_letter);
            return Err(format!(
                "Could not start scheduled task '{}'. Check that drive {}: is free, the remote '{}' is configured in rclone, and WinFsp is installed.",
                task, acc.drive_letter, acc.remote
            ));
        }

        // Fast wait for a new rclone.exe process via Toolhelp32 (200 ms poll, 8 s cap),
        // then one CIM query to confirm which remote that process mounts.
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if cancel_requested(cancel) {
                return Err("cancelled".to_string());
            }
            let pids = rclone_pids();
            if pids.iter().any(|pid| !before.contains(pid)) {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        if cancel_requested(cancel) {
            return Err("cancelled".to_string());
        }
        let mounts = list_rclone_mounts();
        if let Some(pid) = pid_for_remote(&mounts, &acc.remote) {
            notify_drive_added_when_present(&acc.drive_letter);
            return Ok(format!("Running (PID {})", pid));
        }
        notify_drive_removed_after_stop(&acc.drive_letter);
        Err(format!(
            "The task '{}' started, but no rclone mount for '{}' appeared within 8 seconds. Check that drive {}: is free, the remote '{}' is configured in rclone, and WinFsp is installed.",
            task, acc.remote, acc.drive_letter, acc.remote
        ))
    })();

    if result.is_err() {
        // Restore the task to the persisted intent when On fails or is cancelled.
        let _ = set_task_enabled(&task, acc.enabled);
    }
    result
}

fn stop_mount(cfg: &Config, remote: &str) -> Result<String, String> {
    let acc = find_account(cfg, remote).ok_or_else(|| format!("Account '{}' not found in config.", remote))?;
    let task = acc.task_name();
    let _ = run_hidden("schtasks", &["/End", "/TN", &task]);
    let _ = set_task_enabled(&task, false);
    let pids = pids_for_remote(&list_rclone_mounts(), &acc.remote);
    for pid in &pids {
        let _ = run_hidden("taskkill", &["/PID", &pid.to_string(), "/F"]);
    }
    let result = if pids.is_empty() {
        Ok("Stopped".to_string())
    } else {
        // Fast wait for the killed PIDs to disappear via Toolhelp32 (150 ms poll, 5 s cap).
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let alive = rclone_pids();
            if !pids.iter().any(|pid| alive.contains(pid)) {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        // One final CIM check for any rclone process still mounting this remote.
        let still = pids_for_remote(&list_rclone_mounts(), &acc.remote);
        if still.is_empty() {
            Ok("Stopped".to_string())
        } else {
            Err(format!(
                "rclone mount for '{}' is still running (PID {:?}) after the stop attempt.",
                acc.remote, still
            ))
        }
    };
    notify_drive_removed_after_stop(&acc.drive_letter);
    result
}

// Tray Close / no-tray window close cleanup: stop only this config's managed mounts,
// then align each task's enabled state with cfg.enabled without saving config.
const SHUTDOWN_POLL_STEP: Duration = Duration::from_millis(30);
const SHUTDOWN_KILL_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_LETTER_TIMEOUT: Duration = Duration::from_secs(1);

/// Kill each PID with `taskkill /F`, logging the same messages as before.
/// Returns true when at least one taskkill succeeded.
fn kill_rclone_targets(targets: &BTreeSet<u32>, suffix: &str, lines: &mut Vec<String>) -> bool {
    let mut killed = false;
    for pid in targets {
        match run_hidden("taskkill", &["/PID", &pid.to_string(), "/F"]) {
            Ok(o) if o.status.success() => {
                lines.push(format!("killed PID {}{}", pid, suffix));
                killed = true;
            }
            Ok(o) => lines.push(format!(
                "taskkill PID {} failed{}: {}",
                pid,
                suffix,
                combined_output(&o)
            )),
            Err(e) => lines.push(format!(
                "taskkill PID {} spawn error{}: {}",
                pid, suffix, e
            )),
        }
    }
    killed
}

/// Wait until none of `targets` is present in a Toolhelp snapshot (no child
/// process), polling every `SHUTDOWN_POLL_STEP` up to `SHUTDOWN_KILL_TIMEOUT`.
fn wait_rclone_targets_gone(targets: &BTreeSet<u32>, wait_label: &str, lines: &mut Vec<String>) {
    if targets.is_empty() {
        return;
    }
    let deadline = Instant::now() + SHUTDOWN_KILL_TIMEOUT;
    loop {
        let alive = rclone_pids();
        let remaining: Vec<u32> = targets
            .iter()
            .copied()
            .filter(|p| alive.contains(p))
            .collect();
        if remaining.is_empty() {
            return;
        }
        if Instant::now() >= deadline {
            lines.push(format!(
                "still running after {}: {:?}",
                wait_label, remaining
            ));
            return;
        }
        std::thread::sleep(SHUTDOWN_POLL_STEP);
    }
}

fn shutdown_managed_mounts() -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let cfg = load_config();
    let had_managed_letters = cfg
        .accounts
        .iter()
        .any(|acc| drive_letter_present(&acc.drive_letter) == Some(true));

    for acc in &cfg.accounts {
        let task = acc.task_name();
        match run_hidden("schtasks", &["/End", "/TN", &task]) {
            Ok(o) if o.status.success() => {}
            Ok(o) => lines.push(format!(
                "task '{}' /End failed: {}",
                task,
                combined_output(&o)
            )),
            Err(e) => lines.push(format!("task '{}' /End spawn error: {}", task, e)),
        }
    }

    // Fast path: no rclone process means no managed mount to kill. Skip the
    // PowerShell mount list, taskkill and wait loops entirely.
    let mut matched_targets: BTreeSet<u32> = BTreeSet::new();
    if !rclone_pids().is_empty() {
        let mounts = list_rclone_mounts();
        for acc in &cfg.accounts {
            for pid in pids_for_remote(&mounts, &acc.remote) {
                matched_targets.insert(pid);
            }
        }
        let first_targets = matched_targets.clone();
        let killed = kill_rclone_targets(&first_targets, "", &mut lines);
        wait_rclone_targets_gone(&first_targets, "first wait", &mut lines);

        // Final /End pass: an in-flight /Run can start a new helper/rclone while
        // shutdown is running; /End ends the task and its child tree.
        for acc in &cfg.accounts {
            let task = acc.task_name();
            match run_hidden("schtasks", &["/End", "/TN", &task]) {
                Ok(o) if o.status.success() => {}
                Ok(o) => lines.push(format!(
                    "task '{}' final /End failed: {}",
                    task,
                    combined_output(&o)
                )),
                Err(e) => lines.push(format!("task '{}' final /End spawn error: {}", task, e)),
            }
        }

        // At most one re-list after a kill: catches an rclone that surfaced
        // around the final /End. The death check uses the cheap PID snapshot.
        if killed {
            let mounts2 = list_rclone_mounts();
            let mut post_targets: BTreeSet<u32> = BTreeSet::new();
            for acc in &cfg.accounts {
                for pid in pids_for_remote(&mounts2, &acc.remote) {
                    post_targets.insert(pid);
                }
            }
            kill_rclone_targets(&post_targets, " (second pass)", &mut lines);
            matched_targets.extend(post_targets);
        }
        wait_rclone_targets_gone(&matched_targets, "final wait", &mut lines);
    }
    if matched_targets.is_empty() {
        lines.push("no managed rclone mounts running".to_string());
    }

    // Wait briefly for managed mount letters to disappear (only if one was
    // present when shutdown started), then tell Explorer that absent drives
    // were removed so stale drive tiles are dropped before exit.
    if had_managed_letters {
        let letter_deadline = Instant::now() + SHUTDOWN_LETTER_TIMEOUT;
        while Instant::now() < letter_deadline {
            let any_present = cfg
                .accounts
                .iter()
                .any(|acc| drive_letter_present(&acc.drive_letter) == Some(true));
            if !any_present {
                break;
            }
            std::thread::sleep(SHUTDOWN_POLL_STEP);
        }
    }
    let mut seen_letters: BTreeSet<u32> = BTreeSet::new();
    for acc in &cfg.accounts {
        if let Some(idx) = drive_letter_index(&acc.drive_letter) {
            if seen_letters.insert(idx) {
                notify_drive_removed_if_absent(&acc.drive_letter);
            }
        }
    }

    for acc in &cfg.accounts {
        let task = acc.task_name();
        match set_task_enabled(&task, acc.enabled) {
            Ok(()) => lines.push(format!("task '{}' enabled={}", task, acc.enabled)),
            Err(e) => lines.push(format!("task '{}' enabled sync failed: {}", task, e)),
        }
    }
    lines
}

// Scheduled-task entry point: runs before config, tray or eframe initialization.
fn run_mount_helper(args: &[String]) -> i32 {
    let Some(program) = args.first() else {
        log_lines("mount-helper", &["missing rclone path".to_string()]);
        return 1;
    };
    let rest = &args[1..];
    let mut cmd = Command::new(program);
    cmd.args(rest)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            log_lines(
                "mount-helper",
                &[format!("spawn '{}' failed: {}", program, e)],
            );
            return 1;
        }
    };
    match child.wait() {
        Ok(status) => {
            let code = status.code().unwrap_or(1);
            if !status.success() {
                log_lines(
                    "mount-helper",
                    &[format!(
                        "'{}' exited with {}",
                        program,
                        status
                            .code()
                            .map(|c| format!("code {}", c))
                            .unwrap_or_else(|| "no exit code".to_string())
                    )],
                );
            }
            code
        }
        Err(e) => {
            log_lines(
                "mount-helper",
                &[format!("wait '{}' failed: {}", program, e)],
            );
            1
        }
    }
}

// ---------------------------------------------------------------- oauth helpers

fn spawn_oauth(program: &str, args: &[String], log_path: &Path) -> io::Result<(Child, ChildStdin)> {
    let file = File::create(log_path)?;
    let err_file = file.try_clone()?;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(file))
        .stderr(Stdio::from(err_file))
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "rclone stdin pipe unavailable"))?;
    // Answer rclone's interactive confirmations (e.g. "Token already configured - replace it?").
    let _ = stdin.write_all(b"y\ny\ny\ny\n");
    let _ = stdin.flush();
    Ok((child, stdin))
}

/// Delete leftover OAuth sign-in logs. rclone writes tokens and client
/// credentials into these while a sign-in runs, so they must not persist.
fn scrub_stale_oauth_logs(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.starts_with("oauth_") && name.ends_with(".log") && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Last `max_bytes` of a log file as lossy UTF-8. rclone can emit a lot of
/// noise around a fatal error, so the whole tail is scanned instead of one line.
fn read_log_tail(path: &Path, max_bytes: usize) -> String {
    let Ok(bytes) = fs::read(path) else {
        return String::new();
    };
    let start = bytes.len().saturating_sub(max_bytes);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

fn first_signin_url(text: &str) -> Option<String> {
    let mut first_any: Option<String> = None;
    let mut i = 0usize;
    while i < text.len() {
        let rest = &text[i..];
        let a = rest.find("http://").map(|p| (p, "http://"));
        let b = rest.find("https://").map(|p| (p, "https://"));
        let found = match (a, b) {
            (Some(x), Some(y)) => Some(if x.0 <= y.0 { x } else { y }),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        };
        let Some((pos, scheme)) = found else { break };
        let start = i + pos;
        let tail = &text[start + scheme.len()..];
        let end_rel = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}'))
            .unwrap_or(tail.len());
        let url = &text[start..start + scheme.len() + end_rel];
        let url = url.trim_end_matches(|c: char| matches!(c, '.' | ',' | ';'));
        if url.len() > scheme.len() + 3 {
            let lower = url.to_ascii_lowercase();
            let loopback = lower.starts_with("http://127.0.0.1")
                || lower.starts_with("http://localhost")
                || lower.starts_with("http://[::1]")
                || lower.starts_with("https://127.0.0.1")
                || lower.starts_with("https://localhost");
            if !loopback {
                return Some(url.to_string());
            }
            if first_any.is_none() {
                first_any = Some(url.to_string());
            }
        }
        i = start + scheme.len() + end_rel;
        if i <= start {
            i = start + 1;
        }
    }
    first_any
}

// ---------------------------------------------------------------- CLI

fn run_cli(args: &[String]) -> i32 {
    let cmd = args[0].to_ascii_lowercase();
    let mut cfg = load_config();
    // Ensure legacy OAuth presets are migrated even when only CLI runs.
    let _ = load_presets();
    match cmd.as_str() {
        "--status" => {
            let mounts = list_rclone_mounts();
            let mut lines = Vec::new();
            for acc in &cfg.accounts {
                lines.push(format!(
                    "{}:{}: {} enabled={}",
                    acc.remote,
                    acc.drive_letter,
                    status_text(&mounts, &acc.remote),
                    acc.enabled
                ));
            }
            if lines.is_empty() {
                lines.push("(no accounts configured)".to_string());
            }
            log_lines("--status", &lines);
            0
        }
        "--on" | "--off" => {
            let on = cmd == "--on";
            let remote = match args.get(1).map(|s| s.trim().to_string()) {
                Some(r) if !r.is_empty() => r,
                _ => {
                    log_lines(
                        &cmd,
                        &[format!(
                            "Missing REMOTE argument. Usage: mountstorage.exe {} REMOTE",
                            cmd
                        )],
                    );
                    return 2;
                }
            };
            if on {
                let _ = ensure_rclone_in_config(&mut cfg);
            }
            let result = if on {
                start_mount(&cfg, &remote, None)
            } else {
                stop_mount(&cfg, &remote)
            };
            let mut lines = Vec::new();
            let code = match result {
                Ok(text) => {
                    let mut display = remote.clone();
                    let mut found = false;
                    if let Some(acc) = find_account_mut(&mut cfg, &remote) {
                        acc.enabled = on;
                        display = format!("{}:{}", acc.remote, acc.drive_letter);
                        found = true;
                    }
                    if found {
                        let _ = save_config(&cfg);
                    }
                    lines.push(format!("{}: {}", display, text));
                    0
                }
                Err(e) => {
                    lines.push(format!("{}: {}", remote, e));
                    1
                }
            };
            log_lines(&cmd, &lines);
            code
        }
        "--sync" => {
            let _ = ensure_rclone_in_config(&mut cfg);
            let mut lines = Vec::new();
            let mut ok = true;
            match cfg.rclone_path.clone() {
                None => {
                    lines.push(
                        "rclone.exe not found (PATH, WinGet Links, Program Files\\rclone, scoop shims)"
                            .to_string(),
                    );
                    ok = false;
                }
                Some(rclone) => {
                    for acc in &cfg.accounts {
                        let task = acc.task_name();
                        match ensure_task(acc, &rclone) {
                            Ok(()) => match set_task_enabled(&task, acc.enabled) {
                                Ok(()) => lines.push(format!(
                                    "{}:{}: task '{}' ok, enabled={}",
                                    acc.remote, acc.drive_letter, task, acc.enabled
                                )),
                                Err(e) => {
                                    lines.push(format!(
                                        "{}:{}: {}",
                                        acc.remote, acc.drive_letter, e
                                    ));
                                    ok = false;
                                }
                            },
                            Err(e) => {
                                lines.push(format!("{}:{}: {}", acc.remote, acc.drive_letter, e));
                                ok = false;
                            }
                        }
                    }
                    if cfg.accounts.is_empty() {
                        lines.push("(no accounts configured)".to_string());
                    }
                }
            }
            log_lines("--sync", &lines);
            if ok {
                0
            } else {
                1
            }
        }
        _ => 0,
    }
}

fn tray_present(ctx: &egui::Context, hwnd_slot: &AtomicIsize, present_requested: &AtomicBool) {
    let hwnd = hwnd_slot.load(Ordering::SeqCst);
    if hwnd == 0 {
        return;
    }
    let cmd = if unsafe { IsIconic(hwnd) } != 0 {
        SW_RESTORE
    } else {
        SW_SHOW
    };
    unsafe {
        ShowWindow(hwnd, cmd);
        SetForegroundWindow(hwnd);
    }
    present_requested.store(true, Ordering::SeqCst);
    log_lines("tray: open", &[]);
    ctx.request_repaint();
}

/// Window X hides to the tray only when a tray exists and close-to-tray is enabled.
fn should_hide_to_tray(tray_present: bool, disable_close_to_tray: bool) -> bool {
    tray_present && !disable_close_to_tray
}

fn begin_tray_shutdown(
    closing: &Arc<AtomicBool>,
    oauth_pid: &Arc<AtomicU32>,
    tag: &'static str,
) {
    if closing.swap(true, Ordering::SeqCst) {
        return;
    }
    log_lines(tag, &[]);
    let pid = oauth_pid.swap(0, Ordering::SeqCst);
    std::thread::spawn(move || {
        if pid != 0 {
            match run_hidden("taskkill", &["/PID", &pid.to_string(), "/F"]) {
                Ok(o) if o.status.success() => {
                    log_lines("tray: oauth", &[format!("killed OAuth PID {}", pid)])
                }
                Ok(o) => log_lines(
                    "tray: oauth",
                    &[format!(
                        "taskkill OAuth PID {} failed: {}",
                        pid,
                        combined_output(&o)
                    )],
                ),
                Err(e) => log_lines(
                    "tray: oauth",
                    &[format!("taskkill OAuth PID {} spawn error: {}", pid, e)],
                ),
            }
        }
        let lines = shutdown_managed_mounts();
        log_lines("tray: shutdown", &lines);
        std::process::exit(0);
    });
}

fn build_tray() -> Result<(TrayIcon, MenuId, MenuId), String> {
    let open_item = MenuItem::with_id("open", "Open", true, None);
    let separator = PredefinedMenuItem::separator();
    let close_item = MenuItem::with_id("close", "Close", true, None);
    let open_id = open_item.id().clone();
    let close_id = close_item.id().clone();
    let menu = Menu::new();
    menu.append(&open_item).map_err(|e| e.to_string())?;
    menu.append(&separator).map_err(|e| e.to_string())?;
    menu.append(&close_item).map_err(|e| e.to_string())?;
    let icon = Icon::from_rgba(include_bytes!("../assets/icon_32.rgba").to_vec(), 32, 32)
        .map_err(|e| format!("icon: {}", e))?;
    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("MountStorage")
        .with_icon(icon)
        .with_menu_on_left_click(false)
        .build()
        .map_err(|e| e.to_string())?;
    Ok((tray, open_id, close_id))
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|s| s.as_str()) == Some("--mount-helper") {
        let code = run_mount_helper(&args[1..]);
        std::process::exit(code);
    }
    // OAuth logs hold tokens while a sign-in runs; remove any left by a crash.
    scrub_stale_oauth_logs(&base_dir());
    if let Some(first) = args.first() {
        let cmd = first.to_ascii_lowercase();
        if matches!(cmd.as_str(), "--status" | "--on" | "--off" | "--sync") {
            let code = run_cli(&args);
            std::process::exit(code);
        }
    }
    let (tray, open_id, close_id, tray_error) = match build_tray() {
        Ok((tray, open_id, close_id)) => {
            log_lines("tray: created", &[]);
            (Some(tray), open_id, close_id, None)
        }
        Err(e) => {
            log_lines("tray: creation failed", &[e.clone()]);
            (None, MenuId::new("open"), MenuId::new("close"), Some(e))
        }
    };
    let icon = eframe::egui::IconData {
        rgba: include_bytes!("../assets/icon_256.rgba").to_vec(),
        width: 256,
        height: 256,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 660.0])
            .with_min_inner_size([860.0, 560.0])
            .with_icon(icon),
        ..Default::default()
    };
    eframe::run_native(
        "MountStorage",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(cc, tray, open_id, close_id, tray_error)))),
    )
}

// ---------------------------------------------------------------- GUI

const UI_BG: egui::Color32 = egui::Color32::from_rgb(15, 20, 27);
const UI_PANEL: egui::Color32 = egui::Color32::from_rgb(21, 28, 38);
const UI_CARD: egui::Color32 = egui::Color32::from_rgb(27, 36, 48);
const UI_CARD_HOVER: egui::Color32 = egui::Color32::from_rgb(33, 44, 58);
const UI_BORDER: egui::Color32 = egui::Color32::from_rgb(43, 56, 72);
const UI_ACCENT: egui::Color32 = egui::Color32::from_rgb(79, 142, 247);
const UI_TEXT: egui::Color32 = egui::Color32::from_rgb(230, 237, 243);
const UI_MUTED: egui::Color32 = egui::Color32::from_rgb(139, 152, 169);
const UI_GREEN: egui::Color32 = egui::Color32::from_rgb(52, 199, 123);
const UI_AMBER: egui::Color32 = egui::Color32::from_rgb(242, 169, 59);
const UI_RED: egui::Color32 = egui::Color32::from_rgb(240, 93, 94);

#[derive(Clone, Copy)]
enum RowAction {
    Toggle(bool),
    Cache(bool),
    Edit,
    Open,
    Reconnect,
    Remove,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AddStep {
    PickProvider,
    Configure,
}

struct AddForm {
    step: AddStep,
    search: String,
    category: String,
    catalog_idx: Option<usize>,
    remote: String,
    letter: String,
    volume: String,
    remote_edited: bool,
    values: BTreeMap<String, String>,
    preset_name: String,
    error: String,
    invalid_field: Option<String>,
}

struct EditForm {
    idx: usize,
    remote: String,
    letter: String,
    volume: String,
    is_oauth: bool,
    client_id: String,
    client_id_edited: bool,
    existing_client_id: Option<String>,
    client_secret: String,
    has_stored_secret: bool,
    client_loading: bool,
    client_load_err: Option<String>,
    error: String,
    invalid_field: Option<String>,
}

struct ValidAdd {
    remote: String,
    letter: String,
    volume: String,
    backend: String,
    provider_label: String,
    auth: String,
    values: Vec<(String, String)>,
    form_idx: Option<usize>,
}

fn account_from_valid(v: &ValidAdd) -> Account {
    Account {
        backend: v.backend.clone(),
        provider_label: v.provider_label.clone(),
        auth: v.auth.clone(),
        remote: v.remote.clone(),
        drive_letter: v.letter.clone(),
        volume_name: v.volume.clone(),
        enabled: false,
        task_name: String::new(),
        vfs_cache: false,
    }
}

enum FlowKind {
    AddConnect {
        letter: String,
        volume: String,
        backend: String,
        provider_label: String,
        auth: String,
    },
    Reconnect,
}

struct OAuthFlow {
    kind: FlowKind,
    remote: String,
    provider_label: String,
    child: Child,
    stdin: Option<ChildStdin>,
    log_path: PathBuf,
    note: String,
}

enum SyncCtx {
    Added(String),
    Reconnected(String),
    CacheChanged,
    Edited(String),
}

enum Job {
    Startup { cfg: Config },
    Refresh,
    Start { idx: usize, acc: Account, rclone: Option<String> },
    Stop { idx: usize, acc: Account },
    Remove { idx: usize, acc: Account },
    Sync { cfg: Config, ctx: SyncCtx },
    AddPrecheck { form: AddForm, v: ValidAdd, rclone_path: Option<String> },
    LoadClient { idx: usize, remote: String, rclone_path: Option<String> },
    UpdateClient {
        form: EditForm,
        client_id: Option<String>,
        client_secret: Option<String>,
        rclone_path: Option<String>,
    },
}

enum PrecheckOutcome {
    Authorized { task_err: Option<String> },
    NeedsReconnect,
    NeedsCreateOAuth { args: Vec<String> },
    Created { task_err: Option<String>, note: String },
    Failed(String),
}

enum JobOutcome {
    Startup {
        rclone_path: Option<String>,
        sync_errs: Vec<String>,
        auto_errs: Vec<String>,
        mounts: Vec<(u32, String)>,
    },
    Refresh {
        mounts: Vec<(u32, String)>,
    },
    Start {
        idx: usize,
        acc: Account,
        result: Result<String, String>,
        mounts: Vec<(u32, String)>,
    },
    Stop {
        idx: usize,
        acc: Account,
        result: Result<String, String>,
        mounts: Vec<(u32, String)>,
    },
    Remove {
        idx: usize,
        acc: Account,
        stop_err: Option<String>,
        mounts: Vec<(u32, String)>,
    },
    Sync {
        ctx: SyncCtx,
        errs: Vec<String>,
        mounts: Vec<(u32, String)>,
    },
    AddPrecheck {
        form: AddForm,
        v: ValidAdd,
        rclone: Option<String>,
        outcome: PrecheckOutcome,
        mounts: Vec<(u32, String)>,
    },
    ClientLoaded {
        idx: usize,
        remote: String,
        result: Result<Option<(Option<String>, bool)>, String>,
    },
    ClientUpdated {
        form: EditForm,
        result: Result<bool, String>,
    },
}

enum WorkerMsg {
    Mounts(Vec<(u32, String)>),
    Done(JobOutcome),
}

struct App {
    cfg: Config,
    presets: Vec<OAuthPreset>,
    mounts: Vec<(u32, String)>,
    message: String,
    message_ok: bool,
    add_form: Option<AddForm>,
    edit_form: Option<EditForm>,
    oauth: Option<OAuthFlow>,
    tray: Option<TrayIcon>,
    job_tx: Sender<Job>,
    job_rx: Receiver<WorkerMsg>,
    busy: Option<String>,
    hwnd: Arc<AtomicIsize>,
    present_requested: Arc<AtomicBool>,
    closing: Arc<AtomicBool>,
    closing_hidden: bool,
    oauth_pid: Arc<AtomicU32>,
    tray_error: Option<String>,
}

// Background worker: runs every slow process/file operation off the UI thread,
// forwards results over the done channel and wakes egui for a repaint.
fn worker_loop(
    job_rx: Receiver<Job>,
    done_tx: Sender<WorkerMsg>,
    wake: egui::Context,
    cancel: Arc<AtomicBool>,
) {
    while let Ok(job) = job_rx.recv() {
        match job {
            Job::Startup { cfg } => {
                let mut wcfg = cfg;
                let rclone_path = ensure_rclone_in_config(&mut wcfg);
                let sync_errs = sync_tasks(&wcfg);
                let mounts = list_rclone_mounts();
                let _ = done_tx.send(WorkerMsg::Mounts(mounts.clone()));
                wake.request_repaint();
                let mut auto_errs: Vec<String> = Vec::new();
                let count = wcfg.accounts.len();
                for idx in 0..count {
                    if cancel.load(Ordering::SeqCst) {
                        break;
                    }
                    let acc = wcfg.accounts[idx].clone();
                    if acc.enabled && pids_for_remote(&mounts, &acc.remote).is_empty() {
                        if let Err(e) =
                            start_mount(&wcfg, &acc.remote, Some(cancel.as_ref()))
                        {
                            if cancel.load(Ordering::SeqCst) {
                                break;
                            }
                            auto_errs.push(format!("'{}': {}", acc.remote, e));
                        }
                    }
                }
                let final_mounts = list_rclone_mounts();
                let _ = done_tx.send(WorkerMsg::Done(JobOutcome::Startup {
                    rclone_path,
                    sync_errs,
                    auto_errs,
                    mounts: final_mounts,
                }));
                wake.request_repaint();
            }
            Job::Refresh => {
                let mounts = list_rclone_mounts();
                let _ = done_tx.send(WorkerMsg::Done(JobOutcome::Refresh { mounts }));
                wake.request_repaint();
            }
            Job::Start { idx, acc, rclone } => {
                let wcfg = Config {
                    version: CONFIG_VERSION,
                    accounts: vec![acc.clone()],
                    rclone_path: rclone,
                    disable_close_to_tray: false,
                };
                let result = start_mount(&wcfg, &acc.remote, Some(cancel.as_ref()));
                let mounts = list_rclone_mounts();
                let _ = done_tx.send(WorkerMsg::Done(JobOutcome::Start {
                    idx,
                    acc,
                    result,
                    mounts,
                }));
                wake.request_repaint();
            }
            Job::Stop { idx, acc } => {
                let wcfg = Config {
                    version: CONFIG_VERSION,
                    accounts: vec![acc.clone()],
                    rclone_path: None,
                    disable_close_to_tray: false,
                };
                let result = stop_mount(&wcfg, &acc.remote);
                let mounts = list_rclone_mounts();
                let _ = done_tx.send(WorkerMsg::Done(JobOutcome::Stop {
                    idx,
                    acc,
                    result,
                    mounts,
                }));
                wake.request_repaint();
            }
            Job::Remove { idx, acc } => {
                let wcfg = Config {
                    version: CONFIG_VERSION,
                    accounts: vec![acc.clone()],
                    rclone_path: None,
                    disable_close_to_tray: false,
                };
                let stop_err = stop_mount(&wcfg, &acc.remote).err();
                if stop_err.is_some() {
                    // Keep the task so the account can still be stopped/retried later.
                    notify_drive_removed_if_absent(&acc.drive_letter);
                } else {
                    let task = acc.task_name();
                    let _ = run_hidden("schtasks", &["/Delete", "/TN", &task, "/F"]);
                }
                let mounts = list_rclone_mounts();
                let _ = done_tx.send(WorkerMsg::Done(JobOutcome::Remove {
                    idx,
                    acc,
                    stop_err,
                    mounts,
                }));
                wake.request_repaint();
            }
            Job::Sync { cfg, ctx } => {
                let errs = sync_tasks(&cfg);
                let mounts = list_rclone_mounts();
                let _ = done_tx.send(WorkerMsg::Done(JobOutcome::Sync { ctx, errs, mounts }));
                wake.request_repaint();
            }
            Job::AddPrecheck { form, v, rclone_path } => {
                let wcfg = Config {
                    version: CONFIG_VERSION,
                    accounts: Vec::new(),
                    rclone_path,
                    disable_close_to_tray: false,
                };
                let rclone = wcfg
                    .rclone_path
                    .clone()
                    .filter(|p| Path::new(p).is_file())
                    .or_else(|| resolve_rclone(&wcfg));
                let Some(rclone) = rclone else {
                    let outcome = PrecheckOutcome::Failed(
                        "rclone.exe not found on PATH or in the usual install folders.".to_string(),
                    );
                    let _ = done_tx.send(WorkerMsg::Done(JobOutcome::AddPrecheck {
                        form,
                        v,
                        rclone: None,
                        outcome,
                        mounts: Vec::new(),
                    }));
                    wake.request_repaint();
                    continue;
                };
                let outcome = run_add_precheck(&rclone, &v);
                let mounts = list_rclone_mounts();
                let _ = done_tx.send(WorkerMsg::Done(JobOutcome::AddPrecheck {
                    form,
                    v,
                    rclone: Some(rclone),
                    outcome,
                    mounts,
                }));
                wake.request_repaint();
            }
            Job::LoadClient { idx, remote, rclone_path } => {
                let wcfg = Config {
                    version: CONFIG_VERSION,
                    accounts: Vec::new(),
                    rclone_path,
                    disable_close_to_tray: false,
                };
                let rclone = wcfg
                    .rclone_path
                    .clone()
                    .filter(|p| Path::new(p).is_file())
                    .or_else(|| resolve_rclone(&wcfg));
                let result = match rclone {
                    Some(rclone) => match run_hidden(
                        &rclone,
                        &["config", "dump", "--ask-password=false"],
                    ) {
                        Ok(o) if o.status.success() => {
                            let dump_text = String::from_utf8_lossy(&o.stdout);
                            dump_remote_client_id(&dump_text, &remote)
                        }
                        Ok(o) => {
                            let last = last_nonempty_line(&output_text(&o));
                            Err(if last.is_empty() {
                                "Could not read rclone config.".to_string()
                            } else {
                                format!("Could not read rclone config: {}", last)
                            })
                        }
                        Err(e) => Err(format!("Could not run rclone: {}", e)),
                    },
                    None => Err(
                        "rclone.exe not found on PATH or in the usual install folders.".to_string(),
                    ),
                };
                let _ = done_tx.send(WorkerMsg::Done(JobOutcome::ClientLoaded {
                    idx,
                    remote,
                    result,
                }));
                wake.request_repaint();
            }
            Job::UpdateClient {
                form,
                client_id,
                client_secret,
                rclone_path,
            } => {
                let wcfg = Config {
                    version: CONFIG_VERSION,
                    accounts: Vec::new(),
                    rclone_path,
                    disable_close_to_tray: false,
                };
                let rclone = wcfg
                    .rclone_path
                    .clone()
                    .filter(|p| Path::new(p).is_file())
                    .or_else(|| resolve_rclone(&wcfg));
                let result = match rclone {
                    Some(rclone) => update_oauth_client(
                        &rclone,
                        &form.remote,
                        client_id.as_deref(),
                        client_secret.as_deref(),
                    ),
                    None => Err(
                        "rclone.exe not found on PATH or in the usual install folders.".to_string(),
                    ),
                };
                let _ = done_tx.send(WorkerMsg::Done(JobOutcome::ClientUpdated { form, result }));
                wake.request_repaint();
            }
        }
    }
}

fn first_free_letter(cfg: &Config) -> String {
    let mask = logical_drives_mask();
    let mut used = [false; 26];
    for (i, u) in used.iter_mut().enumerate() {
        if mask & (1u32 << i) != 0 {
            *u = true;
        }
    }
    for acc in &cfg.accounts {
        if let Some(b) = acc.drive_letter.bytes().next() {
            let u = b.to_ascii_uppercase();
            if u.is_ascii_uppercase() {
                used[(u - b'A') as usize] = true;
            }
        }
    }
    (0..26usize)
        .find(|&i| !used[i])
        .map(|i| ((b'A' + i as u8) as char).to_string())
        .unwrap_or_default()
}

fn pretty_field_name(name: &str) -> String {
    name.split('_')
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut c = w.chars();
            match c.next() {
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn required_label(field: &providers::FieldSpec) -> String {
    field
        .help
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| pretty_field_name(&field.name))
}

/// Suggested remote name for a fresh Add form: slug of the catalog entry,
/// with a numeric suffix when an account already uses that name.
fn unique_remote_name(cfg: &Config, base: &str) -> String {
    let taken = |name: &str| {
        cfg.accounts
            .iter()
            .any(|a| a.remote.trim().eq_ignore_ascii_case(name))
    };
    if !taken(base) {
        return base.to_string();
    }
    for n in 2..1000u32 {
        let cand = format!("{}{}", base, n);
        if !taken(&cand) {
            return cand;
        }
    }
    format!("{}x", base)
}

/// Mix `fg` over `bg`; used for subtle tinted chips, pills and badges.
fn tint(fg: egui::Color32, bg: egui::Color32, alpha: f32) -> egui::Color32 {
    let a = alpha.clamp(0.0, 1.0);
    let mix = |f: u8, b: u8| -> u8 {
        (f as f32 * a + b as f32 * (1.0 - a))
            .round()
            .clamp(0.0, 255.0) as u8
    };
    egui::Color32::from_rgb(mix(fg.r(), bg.r()), mix(fg.g(), bg.g()), mix(fg.b(), bg.b()))
}

fn clamp_chars(s: &str, max_chars: usize) -> String {
    let one_line = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() <= max_chars {
        one_line
    } else {
        let mut out: String = one_line.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 8 {
        return s.to_string();
    }
    let keep = max_chars - 1;
    let front = keep / 2;
    let back = keep - front;
    let mut out: String = chars[..front].iter().collect();
    out.push('…');
    out.extend(chars[chars.len() - back..].iter());
    out
}

/// Human label for the auth token stored on an account row.
fn auth_display(auth: &str) -> &'static str {
    match auth.trim().to_ascii_lowercase().as_str() {
        "oauth" => "OAuth",
        "s3" => "S3 key",
        "password" => "Password",
        "apikey" => "API key",
        "special" => "Special",
        "virtual" => "Virtual",
        _ => "Other",
    }
}

fn auth_color(auth: providers::AuthKind) -> egui::Color32 {
    match auth {
        providers::AuthKind::OAuth => UI_ACCENT,
        providers::AuthKind::S3 => UI_AMBER,
        providers::AuthKind::Password => UI_GREEN,
        providers::AuthKind::ApiKey => UI_GREEN,
        providers::AuthKind::Special => UI_MUTED,
        providers::AuthKind::Virtual => UI_MUTED,
    }
}

/// Small rounded chip label.
fn chip(ui: &mut egui::Ui, text: &str, fg: egui::Color32, bg: egui::Color32) -> egui::Response {
    egui::Frame::new()
        .fill(bg)
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(fg).size(11.0))
        })
        .response
}

fn auth_chip(ui: &mut egui::Ui, auth: providers::AuthKind) -> egui::Response {
    let fg = auth_color(auth);
    chip(ui, auth.label(), fg, tint(fg, UI_CARD, 0.16))
}

fn category_chip(ui: &mut egui::Ui, category: providers::Category) -> egui::Response {
    chip(ui, category.label(), UI_MUTED, UI_CARD_HOVER)
}

fn primary_button(ui: &mut egui::Ui, enabled: bool, label: &str) -> egui::Response {
    let (fill, text) = if enabled {
        (UI_ACCENT, egui::Color32::WHITE)
    } else {
        (tint(UI_ACCENT, UI_PANEL, 0.45), UI_MUTED)
    };
    let btn = egui::Button::new(egui::RichText::new(label).color(text).strong())
        .fill(fill)
        .stroke(egui::Stroke::NONE);
    ui.add_enabled(enabled, btn)
}

fn secondary_button(ui: &mut egui::Ui, enabled: bool, label: &str) -> egui::Response {
    let text = if enabled { UI_TEXT } else { UI_MUTED };
    let fill = if enabled {
        UI_CARD_HOVER
    } else {
        tint(UI_CARD_HOVER, UI_CARD, 0.5)
    };
    let btn = egui::Button::new(egui::RichText::new(label).color(text))
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, UI_BORDER));
    ui.add_enabled(enabled, btn)
}

fn danger_button(ui: &mut egui::Ui, enabled: bool, label: &str) -> egui::Response {
    let text = if enabled {
        UI_RED
    } else {
        tint(UI_RED, UI_CARD, 0.5)
    };
    let btn = egui::Button::new(egui::RichText::new(label).color(text).strong())
        .fill(UI_CARD)
        .stroke(egui::Stroke::new(1.0, UI_BORDER));
    ui.add_enabled(enabled, btn)
}

/// Rounded status pill: tinted fill, colored dot and colored text.
fn status_pill(ui: &mut egui::Ui, status: &str, color: egui::Color32) {
    egui::Frame::new()
        .fill(tint(color, UI_CARD, 0.18))
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(9, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 3.5, color);
                ui.add_space(1.0);
                ui.label(
                    egui::RichText::new(status)
                        .color(color)
                        .size(12.0)
                        .strong(),
                );
            });
        });
}

fn status_banner(ui: &mut egui::Ui, ok: bool, text: &str) {
    status_banner_chars(ui, ok, text, 96);
}

fn status_banner_chars(ui: &mut egui::Ui, ok: bool, text: &str, max_chars: usize) {
    let color = if ok { UI_GREEN } else { UI_RED };
    let shown = clamp_chars(text, max_chars);
    egui::Frame::new()
        .fill(tint(color, UI_PANEL, 0.16))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 3.5, color);
                ui.add_space(1.0);
                let resp = ui.label(egui::RichText::new(shown).color(color).size(12.0));
                if text.chars().count() > max_chars {
                    let _ = resp.on_hover_text(text);
                }
            });
        });
}

fn section_card<R>(
    ui: &mut egui::Ui,
    title: &str,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    egui::Frame::new()
        .fill(UI_PANEL)
        .stroke(egui::Stroke::new(1.0, UI_BORDER))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                egui::RichText::new(title)
                    .color(UI_TEXT)
                    .strong()
                    .size(14.0),
            );
            ui.add_space(4.0);
            add(ui)
        })
        .inner
}

/// Apply the dark palette, rounded widgets and compact spacing once at startup.
fn apply_theme(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.panel_fill = UI_PANEL;
    v.window_fill = UI_CARD;
    v.extreme_bg_color = UI_BG;
    v.faint_bg_color = UI_PANEL;
    v.override_text_color = Some(UI_TEXT);
    v.window_stroke = egui::Stroke::new(1.0, UI_BORDER);
    v.window_corner_radius = egui::CornerRadius::same(12);
    v.menu_corner_radius = egui::CornerRadius::same(8);
    v.hyperlink_color = UI_ACCENT;
    v.selection = egui::style::Selection {
        bg_fill: UI_ACCENT,
        stroke: egui::Stroke::new(1.0, UI_ACCENT),
    };
    v.widgets.noninteractive.bg_fill = UI_CARD;
    v.widgets.noninteractive.weak_bg_fill = UI_CARD;
    v.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, UI_BORDER);
    v.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, UI_TEXT);
    v.widgets.noninteractive.corner_radius = egui::CornerRadius::same(6);
    v.widgets.inactive.bg_fill = UI_CARD;
    v.widgets.inactive.weak_bg_fill = UI_CARD;
    v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, UI_BORDER);
    v.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, UI_TEXT);
    v.widgets.inactive.corner_radius = egui::CornerRadius::same(6);
    v.widgets.hovered.bg_fill = UI_CARD_HOVER;
    v.widgets.hovered.weak_bg_fill = UI_CARD_HOVER;
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, UI_BORDER);
    v.widgets.hovered.fg_stroke = egui::Stroke::new(1.5, UI_TEXT);
    v.widgets.hovered.corner_radius = egui::CornerRadius::same(6);
    v.widgets.active.bg_fill = tint(UI_ACCENT, UI_CARD, 0.28);
    v.widgets.active.weak_bg_fill = tint(UI_ACCENT, UI_CARD, 0.28);
    v.widgets.active.bg_stroke = egui::Stroke::new(1.0, UI_ACCENT);
    v.widgets.active.fg_stroke = egui::Stroke::new(1.5, UI_TEXT);
    v.widgets.active.corner_radius = egui::CornerRadius::same(6);
    v.widgets.open.bg_fill = UI_CARD_HOVER;
    v.widgets.open.weak_bg_fill = UI_CARD_HOVER;
    v.widgets.open.bg_stroke = egui::Stroke::new(1.0, UI_BORDER);
    v.widgets.open.fg_stroke = egui::Stroke::new(1.0, UI_TEXT);
    v.widgets.open.corner_radius = egui::CornerRadius::same(6);
    ctx.set_visuals(v);
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.interact_size.y = 30.0;
        style.spacing.window_margin = egui::Margin::same(14);
        style.spacing.scroll.bar_width = 8.0;
        style.spacing.scroll.floating = true;
    });
}

/// Run a widget closure with red widget borders when the field is invalid.
fn show_with_invalid<R>(
    ui: &mut egui::Ui,
    invalid: bool,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    if invalid {
        egui::Frame::new()
            .stroke(egui::Stroke::new(1.0, UI_RED))
            .corner_radius(egui::CornerRadius::same(6))
            .inner_margin(egui::Margin::same(2))
            .show(ui, |ui| {
                let red = egui::Stroke::new(1.0, UI_RED);
                let w = &mut ui.visuals_mut().widgets;
                w.inactive.bg_stroke = red;
                w.hovered.bg_stroke = red;
                w.active.bg_stroke = red;
                w.open.bg_stroke = red;
                add(ui)
            })
            .inner
    } else {
        add(ui)
    }
}

fn show_plain_label(ui: &mut egui::Ui, text: &str, required: bool, invalid: bool, tip: &str) {
    let mut name_resp = None;
    ui.horizontal(|ui| {
        let rich = egui::RichText::new(text)
            .color(if invalid { UI_RED } else { UI_TEXT })
            .strong()
            .size(13.0);
        let resp = ui.label(rich);
        if required {
            ui.label(egui::RichText::new("*").color(UI_RED).strong());
        }
        name_resp = Some(resp);
    });
    if let Some(resp) = name_resp {
        if !tip.trim().is_empty() {
            let _ = resp.on_hover_text(tip.trim());
        }
    }
}

/// Label for a dynamic option: prettified name, red `*` when required, muted
/// first help line below and full help as hover tooltip.
fn show_field_label(ui: &mut egui::Ui, field: &providers::FieldSpec, invalid: bool) {
    let name_txt = pretty_field_name(&field.name);
    let resp = ui
        .horizontal(|ui| {
            let resp = ui.label(
                egui::RichText::new(name_txt)
                    .color(if invalid { UI_RED } else { UI_TEXT })
                    .strong()
                    .size(13.0),
            );
            if field.required {
                ui.label(egui::RichText::new("*").color(UI_RED).strong());
            }
            resp
        })
        .inner;
    let tip = field.help.trim();
    if !tip.is_empty() {
        let _ = resp.on_hover_text(tip);
    }
    if let Some(line) = field
        .help
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
    {
        ui.label(
            egui::RichText::new(clamp_chars(line, 110))
                .color(UI_MUTED)
                .size(11.0),
        );
    }
}

/// One dynamic option widget. Edits are written back into `values` only when
/// the user actually changes the widget, so untouched defaults stay implicit.
fn show_dynamic_field(
    ui: &mut egui::Ui,
    field: &providers::FieldSpec,
    values: &mut BTreeMap<String, String>,
    invalid: bool,
) {
    let name = field.name.clone();
    let ty = field.option_type.to_ascii_lowercase();
    show_with_invalid(ui, invalid, |ui| {
        if ty == "bool" {
            let mut b = field.value.eq_ignore_ascii_case("true") || field.value == "1";
            if ui.checkbox(&mut b, "Enabled").changed() {
                values.insert(
                    name.clone(),
                    if b { "true" } else { "false" }.to_string(),
                );
            }
            return;
        }
        let mut val = values
            .get(&name)
            .cloned()
            .unwrap_or_else(|| field.value.clone());
        let before = val.clone();
        let secret = field.is_secret();
        let combo = !secret
            && (ty == "enum"
                || ty.contains('|')
                || name == "provider"
                || name == "vendor"
                || !field.examples.is_empty());
        if combo {
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt(("add_field_combo", name.as_str()))
                    .width(240.0)
                    .selected_text(if val.is_empty() {
                        "(select or type)".to_string()
                    } else {
                        val.clone()
                    })
                    .show_ui(ui, |ui| {
                        for ex in &field.examples {
                            ui.selectable_value(&mut val, ex.value.clone(), ex.value.as_str());
                        }
                    });
                ui.add(
                    egui::TextEdit::singleline(&mut val)
                        .desired_width(150.0)
                        .hint_text("custom value"),
                );
            });
        } else if secret {
            ui.add(
                egui::TextEdit::singleline(&mut val)
                    .password(true)
                    .desired_width(400.0),
            );
        } else {
            ui.add(egui::TextEdit::singleline(&mut val).desired_width(400.0));
        }
        if val != before {
            values.insert(name, val);
        }
    });
}

fn show_field_row(
    ui: &mut egui::Ui,
    field: &providers::FieldSpec,
    values: &mut BTreeMap<String, String>,
    invalid_field: Option<&str>,
) {
    let invalid = invalid_field == Some(field.name.as_str());
    ui.vertical(|ui| {
        show_field_label(ui, field, invalid);
        if field.from_preset {
            let shown = if field.is_secret() && !field.value.is_empty() {
                "••••••".to_string()
            } else if field.value.trim().is_empty() {
                "(empty)".to_string()
            } else {
                clamp_chars(&field.value, 48)
            };
            chip(
                ui,
                &format!("{}  · fixed by provider preset", shown),
                UI_MUTED,
                UI_CARD_HOVER,
            );
        } else {
            show_dynamic_field(ui, field, values, invalid);
        }
    });
    ui.add_space(2.0);
}

fn validate_add(cfg: &Config, f: &AddForm) -> Result<ValidAdd, (String, Option<String>)> {
    let idx = match f.catalog_idx {
        Some(i) => i,
        None => return Err(("Choose a provider first.".to_string(), None)),
    };
    let catalog = providers::catalog_entries();
    let entry = catalog
        .get(idx)
        .ok_or_else(|| ("Choose a provider first.".to_string(), None))?;
    let remote = f.remote.trim().to_string();
    if remote.is_empty() {
        return Err(("Remote name is required.".to_string(), Some("remote".to_string())));
    }
    if !remote
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err((
            "Remote name may only contain letters, digits, '_' and '-'.".to_string(),
            Some("remote".to_string()),
        ));
    }
    let letter_raw = f.letter.trim().to_ascii_uppercase();
    let mut lc = letter_raw.chars();
    let letter = match (lc.next(), lc.next()) {
        (Some(c), None) if c.is_ascii_uppercase() => c.to_string(),
        _ => {
            return Err((
                "Drive letter must be a single letter A-Z.".to_string(),
                Some("letter".to_string()),
            ))
        }
    };
    let mask = logical_drives_mask();
    let bit = (letter.as_bytes()[0] - b'A') as u32;
    if mask & (1u32 << bit) != 0 {
        return Err((
            format!(
                "Drive letter {}: is already in use by Windows or another drive.",
                letter
            ),
            Some("letter".to_string()),
        ));
    }
    if cfg
        .accounts
        .iter()
        .any(|a| a.remote.eq_ignore_ascii_case(&remote))
    {
        return Err((
            format!("Remote '{}' is already managed.", remote),
            Some("remote".to_string()),
        ));
    }
    if cfg
        .accounts
        .iter()
        .any(|a| a.drive_letter.trim().eq_ignore_ascii_case(&letter))
    {
        return Err((
            format!("Drive letter {}: is already used by another account.", letter),
            Some("letter".to_string()),
        ));
    }
    let volume = {
        let v = f.volume.trim();
        if v.is_empty() {
            entry.display.to_string()
        } else {
            v.to_string()
        }
    };

    let meta = providers::backend(entry.backend);
    let fields = match meta {
        Some(p) => providers::build_fields(p, entry.presets, &f.values),
        None => Vec::new(),
    };
    // Effective value after catalog presets override the form's entries.
    let eff_value = |name: &str| -> String {
        if let Some((_, v)) = entry.presets.iter().rev().find(|(k, _)| *k == name) {
            return v.trim().to_string();
        }
        f.values.get(name).map(|s| s.trim().to_string()).unwrap_or_default()
    };
    let provider_gate = eff_value("provider");
    if entry.backend.eq_ignore_ascii_case("s3") && entry.presets.is_empty() && provider_gate.is_empty() {
        let label = fields
            .iter()
            .find(|x| x.name == "provider")
            .map(required_label)
            .unwrap_or_else(|| "Provider".to_string());
        return Err((format!("Required: {}", label), Some("provider".to_string())));
    }
    if provider_gate.eq_ignore_ascii_case("Other") && eff_value("endpoint").is_empty() {
        let label = fields
            .iter()
            .find(|x| x.name == "endpoint")
            .map(required_label)
            .unwrap_or_else(|| "Endpoint".to_string());
        return Err((format!("Required: {}", label), Some("endpoint".to_string())));
    }
    // rclone's shared Google Drive client is retired; a blank pair fails at
    // token exchange, so require the user's own OAuth client up front.
    if entry.backend.eq_ignore_ascii_case("drive") {
        if eff_value("client_id").is_empty() {
            return Err((
                "Enter your Google OAuth Client ID.".to_string(),
                Some("client_id".to_string()),
            ));
        }
        if eff_value("client_secret").is_empty() {
            return Err((
                "Enter your Google OAuth Client secret.".to_string(),
                Some("client_secret".to_string()),
            ));
        }
    }
    for field in &fields {
        if !field.required {
            continue;
        }
        if field.value.trim().is_empty() {
            return Err((
                format!("Required: {}", required_label(field)),
                Some(field.name.clone()),
            ));
        }
    }

    // Export effective values: presets plus non-empty trimmed user entries.
    let mut exported: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in entry.presets {
        if !v.trim().is_empty() {
            exported.insert((*k).to_string(), v.trim().to_string());
        }
    }
    for (k, v) in &f.values {
        let k = k.trim();
        let v = v.trim();
        if k.is_empty() || v.is_empty() {
            continue;
        }
        exported.insert(k.to_string(), v.to_string());
    }
    let values: Vec<(String, String)> = exported.into_iter().collect();
    let auth = entry.auth.as_str().to_string();
    Ok(ValidAdd {
        remote,
        letter,
        volume,
        backend: entry.backend.to_string(),
        provider_label: entry.display.to_string(),
        auth,
        values,
        form_idx: Some(idx),
    })
}

fn validate_edit_with_mask(
    cfg: &Config,
    idx: usize,
    letter_raw: &str,
    volume_raw: &str,
    mask: u32,
) -> Result<(String, String), (String, Option<String>)> {
    let acc = cfg
        .accounts
        .get(idx)
        .ok_or_else(|| ("Account no longer exists.".to_string(), None))?;
    let letter_raw = letter_raw.trim().to_ascii_uppercase();
    let mut lc = letter_raw.chars();
    let letter = match (lc.next(), lc.next()) {
        (Some(c), None) if c.is_ascii_uppercase() => c.to_string(),
        _ => {
            return Err((
                "Drive letter must be a single letter A-Z.".to_string(),
                Some("letter".to_string()),
            ))
        }
    };
    let current = acc.drive_letter.trim().to_ascii_uppercase();
    if letter != current {
        let bit = (letter.as_bytes()[0] - b'A') as u32;
        if mask & (1u32 << bit) != 0 {
            return Err((
                format!(
                    "Drive letter {}: is already in use by Windows or another drive.",
                    letter
                ),
                Some("letter".to_string()),
            ));
        }
    }
    if cfg
        .accounts
        .iter()
        .enumerate()
        .any(|(j, a)| j != idx && a.drive_letter.trim().eq_ignore_ascii_case(&letter))
    {
        return Err((
            format!("Drive letter {}: is already used by another account.", letter),
            Some("letter".to_string()),
        ));
    }
    let volume = {
        let v = volume_raw.trim();
        if v.is_empty() {
            let p = acc.provider_label.trim();
            if p.is_empty() {
                "Google Drive".to_string()
            } else {
                p.to_string()
            }
        } else {
            v.to_string()
        }
    };
    Ok((letter, volume))
}

fn validate_edit(
    cfg: &Config,
    idx: usize,
    letter_raw: &str,
    volume_raw: &str,
) -> Result<(String, String), (String, Option<String>)> {
    validate_edit_with_mask(cfg, idx, letter_raw, volume_raw, logical_drives_mask())
}

/// Broken out for tests and the worker: build `rclone config create` arguments
/// in deterministic key order. OAuth creates never pass token/auth endpoints
/// or interactive config_* answers; other backends pass every non-empty value.
fn build_create_args(
    remote: &str,
    backend: &str,
    values: &[(String, String)],
    auth_is_oauth: bool,
) -> Vec<String> {
    let mut pairs: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in values {
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }
        if auth_is_oauth {
            let kl = key.to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "token" | "auth_url" | "token_url" | "client_credentials" | "config_is_local"
            ) || kl.starts_with("config_")
            {
                continue;
            }
        }
        pairs.insert(key, val);
    }
    let mut args = vec![
        "config".to_string(),
        "create".to_string(),
        remote.to_string(),
        backend.to_string(),
    ];
    for (k, v) in pairs {
        args.push(k.to_string());
        args.push(v.to_string());
    }
    args
}

fn strip_control(line: &str) -> String {
    line.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_line(line: &str) -> String {
    strip_control(line).chars().take(200).collect()
}

/// Output lines longer than this are only useful for tokens/log blobs.
const ERROR_LINE_MAX_CHARS: usize = 200;
/// OAuth rclone logs can carry a lot of noise around the fatal line.
const ERROR_TAIL_MAX_BYTES: usize = 65_536;
/// Unbroken base64/hex-ish runs at least this long are treated as tokens.
const LONG_RUN_LIMIT: usize = 40;

const SENSITIVE_KEYS: &[&str] = &[
    "access_token",
    "refresh_token",
    "client_secret",
    "password",
    "id_token",
    "token",
];

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_value_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b',' | b';' | b'&' | b'"' | b'\'' | b'}' | b']' | b')')
}

/// Length of the key inside a quoted `"key"` starting at `start`, when that
/// key is one of the sensitive ones.
fn quoted_sensitive_key(bytes: &[u8], start: usize) -> Option<usize> {
    let content_start = start + 1;
    let mut end = content_start;
    while end < bytes.len() && bytes[end] != b'"' {
        if end - content_start > 32 {
            return None;
        }
        end += 1;
    }
    if end >= bytes.len() {
        return None;
    }
    let key = &bytes[content_start..end];
    SENSITIVE_KEYS
        .iter()
        .find(|k| key.eq_ignore_ascii_case(k.as_bytes()))
        .map(|_| end - content_start)
}

/// Index of the sensitive key starting at `pos`, when `pos` begins a word.
fn sensitive_key_at(bytes: &[u8], pos: usize) -> Option<usize> {
    if pos > 0 && is_ident_byte(bytes[pos - 1]) {
        return None;
    }
    for (idx, key) in SENSITIVE_KEYS.iter().enumerate() {
        let k = key.as_bytes();
        if pos + k.len() <= bytes.len()
            && bytes[pos..pos + k.len()].eq_ignore_ascii_case(k)
            && (pos + k.len() == bytes.len() || !is_ident_byte(bytes[pos + k.len()]))
        {
            return Some(idx);
        }
    }
    None
}

/// Replace the values of sensitive `"key":"value"` / `key=value` pairs with
/// `[redacted]`, keeping keys and surrounding diagnostics.
fn redact_key_assignments(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if let Some(key_len) = quoted_sensitive_key(bytes, i) {
                let mut k = i + 1 + key_len + 1;
                while k < bytes.len() && bytes[k] == b' ' {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b':' {
                    k += 1;
                    while k < bytes.len() && bytes[k] == b' ' {
                        k += 1;
                    }
                    if k < bytes.len() && bytes[k] == b'"' {
                        if let Some(rel) = bytes[k + 1..].iter().position(|&b| b == b'"') {
                            let value_end = k + 1 + rel;
                            out.push_str(&line[cursor..k]);
                            out.push_str("\"[redacted]\"");
                            cursor = value_end + 1;
                            i = cursor;
                            continue;
                        }
                    } else if k < bytes.len() && !is_value_delim(bytes[k]) {
                        let mut v = k;
                        while v < bytes.len() && !is_value_delim(bytes[v]) {
                            v += 1;
                        }
                        out.push_str(&line[cursor..k]);
                        out.push_str("[redacted]");
                        cursor = v;
                        i = v;
                        continue;
                    }
                }
            }
        }
        if is_ident_byte(bytes[i]) {
            if let Some(key_idx) = sensitive_key_at(bytes, i) {
                let mut k = i + SENSITIVE_KEYS[key_idx].len();
                while k < bytes.len() && bytes[k] == b' ' {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b'=' {
                    k += 1;
                    while k < bytes.len() && bytes[k] == b' ' {
                        k += 1;
                    }
                    if k < bytes.len() && !is_value_delim(bytes[k]) {
                        let mut v = k;
                        while v < bytes.len() && !is_value_delim(bytes[v]) {
                            v += 1;
                        }
                        out.push_str(&line[cursor..k]);
                        out.push_str("[redacted]");
                        cursor = v;
                        i = v;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    out.push_str(&line[cursor..]);
    out
}

fn is_run_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'=')
}

/// Replace any unbroken `[A-Za-z0-9_\-\.=]` run of `LONG_RUN_LIMIT`+ bytes
/// (raw OAuth tokens, base64 blobs) with `[redacted]`.
fn redact_long_runs(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if is_run_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_run_byte(bytes[i]) {
                i += 1;
            }
            if i - start >= LONG_RUN_LIMIT {
                out.push_str(&input[cursor..start]);
                out.push_str("[redacted]");
                cursor = i;
            }
        } else {
            i += 1;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

/// Scrub credential material (sensitive key values and long token-like runs)
/// from a log line while keeping the diagnostic text.
fn redact_credentials(line: &str) -> String {
    redact_long_runs(&redact_key_assignments(line))
}

/// Pick the most useful error line from rclone output/log text and redact any
/// credential material in it. Preference order: last `Fatal error:` line, then
/// the last line mentioning an error/failure, then the last non-empty line.
fn credential_free_error_line(text: &str) -> String {
    let mut fatal: Option<String> = None;
    let mut errish: Option<String> = None;
    let mut last: Option<String> = None;
    for raw in text.lines().rev() {
        let cleaned = strip_control(raw);
        if cleaned.is_empty() {
            continue;
        }
        let low = cleaned.to_ascii_lowercase();
        if fatal.is_none() && low.starts_with("fatal error:") {
            fatal = Some(cleaned.clone());
        }
        if errish.is_none() && (low.contains("error") || low.contains("failed")) {
            errish = Some(cleaned.clone());
        }
        if last.is_none() {
            last = Some(cleaned);
        }
        if fatal.is_some() {
            break;
        }
    }
    let chosen = fatal.or(errish).or(last).unwrap_or_default();
    redact_credentials(&chosen)
        .chars()
        .take(ERROR_LINE_MAX_CHARS)
        .collect()
}

fn last_nonempty_line(text: &str) -> String {
    text.lines()
        .rev()
        .map(sanitize_line)
        .find(|l| !l.is_empty())
        .unwrap_or_default()
}

/// Trimmed non-empty `client_id` / `client_secret` values from an Add/Edit
/// form's dynamic field list.
fn oauth_creds_from_values(values: &[(String, String)]) -> (Option<String>, Option<String>) {
    let find = |key: &str| -> Option<String> {
        values
            .iter()
            .find(|(k, _)| k.trim() == key)
            .map(|(_, v)| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    (find("client_id"), find("client_secret"))
}

/// Build `rclone config update` arguments for a remote's OAuth client.
/// Returns None when there is nothing to change. Keys are omitted when blank.
fn build_update_client_args(
    remote: &str,
    client_id: Option<&str>,
    client_secret: Option<&str>,
) -> Option<Vec<String>> {
    let id = client_id.map(str::trim).filter(|s| !s.is_empty());
    let secret = client_secret.map(str::trim).filter(|s| !s.is_empty());
    if id.is_none() && secret.is_none() {
        return None;
    }
    let mut args = vec![
        "config".to_string(),
        "update".to_string(),
        remote.trim().to_string(),
    ];
    if let Some(id) = id {
        args.push("client_id".to_string());
        args.push(id.to_string());
    }
    if let Some(secret) = secret {
        args.push("client_secret".to_string());
        args.push(secret.to_string());
    }
    args.push("config_refresh_token".to_string());
    args.push("false".to_string());
    args.push("--non-interactive".to_string());
    args.push("--ask-password=false".to_string());
    Some(args)
}

/// rclone's interactive config prompts are JSON objects with `"State"` and
/// `"Option"` keys. Seeing one on stdout means `config update` asked a question.
fn looks_like_question_json(stdout: &str) -> bool {
    stdout.contains("\"State\"") && stdout.contains("\"Option\"")
}

/// Push new OAuth client credentials into rclone's config for `remote`.
/// Returns Ok(false) when there is nothing to update, Ok(true) on success.
fn update_oauth_client(
    rclone: &str,
    remote: &str,
    client_id: Option<&str>,
    client_secret: Option<&str>,
) -> Result<bool, String> {
    let Some(args) = build_update_client_args(remote, client_id, client_secret) else {
        return Ok(false);
    };
    let out = run_hidden_owned(rclone, &args)
        .map_err(|e| format!("Could not run rclone: {}", e))?;
    if !out.status.success() {
        let detail = credential_free_error_line(&output_text(&out));
        let detail = if detail.is_empty() {
            format!(
                "rclone exited with code {}",
                out.status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            )
        } else {
            detail
        };
        return Err(detail);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    if looks_like_question_json(&stdout) {
        return Err("rclone requested interactive input".to_string());
    }
    Ok(true)
}

/// Trimmed OAuth client edit resolved from the Edit dialog. Both None means
/// no credential change.
#[derive(Debug, PartialEq, Eq)]
struct ClientEdit {
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// Validate the OAuth client ID / secret typed into the Edit dialog.
/// The secret must be re-entered alongside any new Client ID.
fn resolve_client_edit(
    existing_id: Option<&str>,
    raw_id: &str,
    raw_secret: &str,
) -> Result<ClientEdit, (String, Option<String>)> {
    let id = raw_id.trim();
    let secret = raw_secret.trim();
    if id.chars().any(|c| c.is_control()) {
        return Err((
            "Client ID may not contain control characters.".to_string(),
            Some("client_id".to_string()),
        ));
    }
    if secret.chars().any(|c| c.is_control()) {
        return Err((
            "Client secret may not contain control characters.".to_string(),
            Some("client_secret".to_string()),
        ));
    }
    let id_changed = !id.is_empty() && existing_id.map(|e| e != id).unwrap_or(true);
    if id_changed && secret.is_empty() {
        return Err((
            "Enter the matching Client secret for the new Client ID.".to_string(),
            Some("client_secret".to_string()),
        ));
    }
    Ok(ClientEdit {
        client_id: id_changed.then(|| id.to_string()),
        client_secret: (!secret.is_empty()).then(|| secret.to_string()),
    })
}

/// Parse `rclone config dump` JSON just enough to find a remote's type.
/// Remote names compare exactly (rclone config sections are case-sensitive);
/// never expose the rest of the dump.
fn dump_remote_type(dump: &str, remote: &str) -> Result<Option<String>, String> {
    let val: serde_json::Value = serde_json::from_str(dump.trim())
        .map_err(|_| "Could not parse rclone config dump.".to_string())?;
    let obj = val
        .as_object()
        .ok_or_else(|| "Could not parse rclone config dump.".to_string())?;
    for (name, section) in obj {
        if name == remote.trim() {
            let ty = section
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            return Ok(Some(ty));
        }
    }
    Ok(None)
}

/// Parse `rclone config dump` JSON to read a remote's OAuth client settings.
/// Remote names compare exactly. Returns `(client_id, has_nonempty_client_secret)`;
/// the secret value is never returned or logged.
fn dump_remote_client_id(
    dump: &str,
    remote: &str,
) -> Result<Option<(Option<String>, bool)>, String> {
    let val: serde_json::Value = serde_json::from_str(dump.trim())
        .map_err(|_| "Could not parse rclone config dump.".to_string())?;
    let obj = val
        .as_object()
        .ok_or_else(|| "Could not parse rclone config dump.".to_string())?;
    for (name, section) in obj {
        if name == remote.trim() {
            let id = section
                .get("client_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let has_secret = section
                .get("client_secret")
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            return Ok(Some((id, has_secret)));
        }
    }
    Ok(None)
}

/// Connection smoke test: `rclone lsd <remote>: --max-depth 1`. Returns
/// (ok, last non-empty output line) without logging the output.
fn probe_remote(rclone: &str, remote: &str) -> (bool, String) {
    match run_hidden(
        rclone,
        &[
            "lsd",
            &format!("{}:", remote),
            "--max-depth",
            "1",
            "--ask-password=false",
        ],
    ) {
        Ok(o) if o.status.success() => (true, String::new()),
        Ok(o) => (false, last_nonempty_line(&output_text(&o))),
        Err(e) => (false, format!("could not run rclone: {}", e)),
    }
}

fn current_task_disabled_err(acc: &Account, rclone: &str) -> Option<String> {
    ensure_task(acc, rclone)
        .and_then(|_| set_task_enabled(&acc.task_name(), false))
        .err()
}

/// Off-thread precheck/create/diagnose path for Add account.
fn run_add_precheck(rclone: &str, v: &ValidAdd) -> PrecheckOutcome {
    let dump_out = match run_hidden(rclone, &["config", "dump", "--ask-password=false"]) {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            let last = last_nonempty_line(&output_text(&o));
            return PrecheckOutcome::Failed(if last.is_empty() {
                "Could not read rclone config.".to_string()
            } else {
                format!("Could not read rclone config: {}", last)
            });
        }
        Err(e) => return PrecheckOutcome::Failed(format!("Could not run rclone: {}", e)),
    };
    let dump_text = String::from_utf8_lossy(&dump_out.stdout);
    let existing_type = match dump_remote_type(&dump_text, &v.remote) {
        Ok(t) => t,
        Err(e) => return PrecheckOutcome::Failed(e),
    };
    let is_oauth = v.auth.eq_ignore_ascii_case("oauth");

    if let Some(ty) = existing_type {
        if !ty.eq_ignore_ascii_case(&v.backend) {
            let shown = if ty.trim().is_empty() { "(unknown)" } else { ty.trim() };
            return PrecheckOutcome::Failed(format!(
                "Remote '{}' already exists with type '{}'; pick the matching provider or another remote name.",
                v.remote, shown
            ));
        }
        let (ok, last) = probe_remote(rclone, &v.remote);
        if is_oauth {
            if ok {
                let acc = account_from_valid(v);
                PrecheckOutcome::Authorized {
                    task_err: current_task_disabled_err(&acc, rclone),
                }
            } else {
                let (client_id, client_secret) = oauth_creds_from_values(&v.values);
                if let Err(e) = update_oauth_client(
                    rclone,
                    &v.remote,
                    client_id.as_deref(),
                    client_secret.as_deref(),
                ) {
                    return PrecheckOutcome::Failed(format!(
                        "Could not update OAuth client: {}",
                        e
                    ));
                }
                PrecheckOutcome::NeedsReconnect
            }
        } else if ok {
            let acc = account_from_valid(v);
            PrecheckOutcome::Authorized {
                task_err: current_task_disabled_err(&acc, rclone),
            }
        } else {
            let detail = if last.is_empty() {
                "rclone lsd failed".to_string()
            } else {
                last
            };
            PrecheckOutcome::Failed(format!(
                "Remote '{}' exists but connection test failed: {}",
                v.remote, detail
            ))
        }
    } else if is_oauth {
        let mut args = build_create_args(&v.remote, &v.backend, &v.values, true);
        args.push("--ask-password=false".to_string());
        PrecheckOutcome::NeedsCreateOAuth { args }
    } else {
        let mut args = build_create_args(&v.remote, &v.backend, &v.values, false);
        args.push("--ask-password=false".to_string());
        let create_out = match run_hidden_owned(rclone, &args) {
            Ok(o) => o,
            Err(e) => {
                return PrecheckOutcome::Failed(format!("Could not run rclone config create: {}", e))
            }
        };
        if !create_out.status.success() {
            let last = last_nonempty_line(&output_text(&create_out));
            let detail = if last.is_empty() {
                format!(
                    "rclone exited with code {}",
                    create_out
                        .status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "unknown".to_string())
                )
            } else {
                last
            };
            return PrecheckOutcome::Failed(format!("rclone config create failed: {}", detail));
        }
        let (ok, last) = probe_remote(rclone, &v.remote);
        if !ok {
            let _ = run_hidden(
                rclone,
                &["config", "delete", &v.remote, "--ask-password=false"],
            );
            let detail = if last.is_empty() {
                "rclone lsd failed".to_string()
            } else {
                last
            };
            return PrecheckOutcome::Failed(format!("Connection test failed: {}", detail));
        }
        let acc = account_from_valid(v);
        let task_err = current_task_disabled_err(&acc, rclone);
        PrecheckOutcome::Created {
            task_err,
            note: format!("remote created ({})", v.backend),
        }
    }
}

impl App {
    fn new(
        cc: &eframe::CreationContext<'_>,
        tray: Option<TrayIcon>,
        open_id: MenuId,
        close_id: MenuId,
        tray_error: Option<String>,
    ) -> Self {
        // No process or file scanning here: config load, thread startup and the Startup job only.
        let cfg = load_config();
        let ctx = cc.egui_ctx.clone();
        apply_theme(&ctx);

        let (job_tx, jobs_rx) = std::sync::mpsc::channel::<Job>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<WorkerMsg>();
        let closing = Arc::new(AtomicBool::new(false));
        {
            let wake = ctx.clone();
            let cancel = closing.clone();
            std::thread::spawn(move || worker_loop(jobs_rx, done_tx, wake, cancel));
        }

        let hwnd = Arc::new(AtomicIsize::new(0));
        let present_requested = Arc::new(AtomicBool::new(false));
        let oauth_pid = Arc::new(AtomicU32::new(0));

        // Tray/menu callbacks run on tray-icon's own thread. They must not depend on
        // eframe calling update() (a hidden winit window receives no WM_PAINT).
        {
            let ctx = ctx.clone();
            let hwnd = hwnd.clone();
            let present_requested = present_requested.clone();
            let closing = closing.clone();
            let oauth_pid = oauth_pid.clone();
            MenuEvent::set_event_handler(Some(Box::new(move |ev: MenuEvent| {
                if closing.load(Ordering::SeqCst) {
                    return;
                }
                if ev.id == open_id {
                    tray_present(&ctx, &hwnd, &present_requested);
                } else if ev.id == close_id {
                    begin_tray_shutdown(&closing, &oauth_pid, "tray: close");
                    ctx.request_repaint();
                }
            })));
        }
        {
            let ctx = ctx.clone();
            let hwnd = hwnd.clone();
            let present_requested = present_requested.clone();
            let closing = closing.clone();
            TrayIconEvent::set_event_handler(Some(Box::new(move |ev: TrayIconEvent| {
                if closing.load(Ordering::SeqCst) {
                    return;
                }
                match ev {
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                    | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    } => tray_present(&ctx, &hwnd, &present_requested),
                    _ => {}
                }
            })));
        }

        let message = match &tray_error {
            Some(e) => format!("Tray unavailable: {}", e),
            None => String::new(),
        };
        let message_ok = tray_error.is_none();
        let startup_cfg = cfg.clone();
        let mut app = App {
            cfg,
            presets: load_presets(),
            mounts: Vec::new(),
            message,
            message_ok,
            add_form: None,
            edit_form: None,
            oauth: None,
            tray,
            job_tx,
            job_rx: done_rx,
            busy: None,
            hwnd,
            present_requested,
            closing,
            closing_hidden: false,
            oauth_pid,
            tray_error,
        };
        app.enqueue(Job::Startup { cfg: startup_cfg }, "Starting up...".to_string());
        app
    }

    fn set_msg(&mut self, ok: bool, text: String) {
        self.message_ok = ok;
        self.message = text;
    }

    fn enqueue(&mut self, job: Job, label: String) {
        if self.closing.load(Ordering::SeqCst) || self.busy.is_some() {
            return;
        }
        self.busy = Some(label);
        if self.job_tx.send(job).is_err() {
            self.busy = None;
            self.set_msg(false, "Background worker is not running.".to_string());
        }
    }

    fn enqueue_sync(&mut self, ctx: SyncCtx) {
        if self.closing.load(Ordering::SeqCst) {
            return;
        }
        let job = Job::Sync {
            cfg: self.cfg.clone(),
            ctx,
        };
        self.busy = Some("Syncing tasks...".to_string());
        if self.job_tx.send(job).is_err() {
            self.busy = None;
        }
    }

    fn apply_outcome(&mut self, outcome: JobOutcome) {
        self.busy = None;
        match outcome {
            JobOutcome::Startup {
                rclone_path,
                sync_errs,
                auto_errs,
                mounts,
            } => {
                self.cfg.rclone_path = rclone_path;
                self.mounts = mounts;
                let (mut ok, mut text) = if sync_errs.is_empty() {
                    (true, "Ready.".to_string())
                } else {
                    (false, format!("Task sync issues: {}", sync_errs.join("; ")))
                };
                if !auto_errs.is_empty() {
                    let auto_text = format!("Auto-start failed: {}", auto_errs.join("; "));
                    text = if ok {
                        auto_text
                    } else {
                        format!("{} | {}", text, auto_text)
                    };
                    ok = false;
                }
                if let Some(e) = self.tray_error.take() {
                    let tray_text = format!("Tray unavailable: {}", e);
                    text = if ok {
                        tray_text
                    } else {
                        format!("{} | {}", text, tray_text)
                    };
                    ok = false;
                }
                self.set_msg(ok, text);
            }
            JobOutcome::Refresh { mounts } => {
                self.mounts = mounts;
                let n = self.cfg.accounts.len();
                self.set_msg(true, format!("Refreshed status for {} account(s).", n));
            }
            JobOutcome::Start {
                idx,
                acc,
                result,
                mounts,
            } => {
                self.mounts = mounts;
                match result {
                    Ok(text) => {
                        if let Some(a) = self.cfg.accounts.get_mut(idx) {
                            if a.remote == acc.remote {
                                a.enabled = true;
                            }
                        }
                        let _ = save_config(&self.cfg);
                        self.set_msg(
                            true,
                            format!("'{}' mounted at {}: {}.", acc.remote, acc.drive_letter, text),
                        );
                    }
                    Err(e) => {
                        self.set_msg(false, format!("Could not mount '{}': {}", acc.remote, e));
                    }
                }
            }
            JobOutcome::Stop {
                idx,
                acc,
                result,
                mounts,
            } => {
                self.mounts = mounts;
                match result {
                    Ok(_) => {
                        if let Some(a) = self.cfg.accounts.get_mut(idx) {
                            if a.remote == acc.remote {
                                a.enabled = false;
                            }
                        }
                        let _ = save_config(&self.cfg);
                        self.set_msg(
                            true,
                            format!("'{}' stopped ({}: is off).", acc.remote, acc.drive_letter),
                        );
                    }
                    Err(e) => {
                        self.set_msg(false, format!("Could not stop '{}': {}", acc.remote, e));
                    }
                }
            }
            JobOutcome::Remove {
                idx,
                acc,
                stop_err,
                mounts,
            } => {
                self.mounts = mounts;
                if let Some(e) = stop_err {
                    self.set_msg(false, format!("Could not remove '{}': {}", acc.remote, e));
                } else {
                    if idx < self.cfg.accounts.len() && self.cfg.accounts[idx].remote == acc.remote {
                        self.cfg.accounts.remove(idx);
                    }
                    let _ = save_config(&self.cfg);
                    self.set_msg(
                        true,
                        format!("Removed '{}' (the rclone remote itself was kept).", acc.remote),
                    );
                }
            }
            JobOutcome::Sync { ctx, errs, mounts } => {
                self.mounts = mounts;
                match ctx {
                    SyncCtx::Added(remote) => {
                        if errs.is_empty() {
                            self.set_msg(
                                true,
                                format!("Added '{}' (sign-in complete). Turn it on to mount.", remote),
                            );
                        } else {
                            self.set_msg(
                                false,
                                format!("Added '{}' but task setup failed: {}", remote, errs.join("; ")),
                            );
                        }
                    }
                    SyncCtx::Reconnected(remote) => {
                        if errs.is_empty() {
                            self.set_msg(true, format!("Reconnected '{}'.", remote));
                        } else {
                            self.set_msg(
                                false,
                                format!("Reconnected '{}' but task sync failed: {}", remote, errs.join("; ")),
                            );
                        }
                    }
                    SyncCtx::CacheChanged => {
                        self.set_msg(
                            errs.is_empty(),
                            if errs.is_empty() {
                                "Cache setting applied.".to_string()
                            } else {
                                errs.join("; ")
                            },
                        );
                    }
                    SyncCtx::Edited(remote) => {
                        self.set_msg(
                            errs.is_empty(),
                            if errs.is_empty() {
                                format!("Task updated for '{}'.", remote)
                            } else {
                                errs.join("; ")
                            },
                        );
                    }
                }
            }
            JobOutcome::AddPrecheck {
                form,
                v,
                rclone,
                outcome,
                mounts,
            } => {
                self.mounts = mounts;
                match outcome {
                    PrecheckOutcome::Failed(e) => {
                        let mut f = form;
                        f.step = AddStep::Configure;
                        f.catalog_idx = v.form_idx.or(f.catalog_idx);
                        f.error = e;
                        f.invalid_field = None;
                        self.add_form = Some(f);
                    }
                    PrecheckOutcome::Authorized { task_err } => {
                        if let Some(rclone) = rclone {
                            if self.cfg.rclone_path.as_deref() != Some(rclone.as_str()) {
                                self.cfg.rclone_path = Some(rclone);
                            }
                        }
                        self.cfg.accounts.push(account_from_valid(&v));
                        let _ = save_config(&self.cfg);
                        match task_err {
                            None => self.set_msg(
                                true,
                                format!(
                                    "Added '{}' at {}: ({}; rclone remote '{}:' was already configured).",
                                    v.remote, v.letter, v.provider_label, v.remote
                                ),
                            ),
                            Some(e) => self.set_msg(
                                false,
                                format!(
                                    "Added '{}' at {}:, but task setup failed: {}",
                                    v.remote, v.letter, e
                                ),
                            ),
                        }
                    }
                    PrecheckOutcome::Created { task_err, note } => {
                        if let Some(rclone) = rclone {
                            if self.cfg.rclone_path.as_deref() != Some(rclone.as_str()) {
                                self.cfg.rclone_path = Some(rclone);
                            }
                        }
                        self.cfg.accounts.push(account_from_valid(&v));
                        let _ = save_config(&self.cfg);
                        match task_err {
                            None => self.set_msg(
                                true,
                                format!(
                                    "Added '{}' at {}: ({}; {}).",
                                    v.remote, v.letter, v.provider_label, note
                                ),
                            ),
                            Some(e) => self.set_msg(
                                false,
                                format!(
                                    "Added '{}' at {}:, but task setup failed: {}",
                                    v.remote, v.letter, e
                                ),
                            ),
                        }
                    }
                    PrecheckOutcome::NeedsCreateOAuth { args } => {
                        let Some(rclone) = rclone else {
                            self.set_msg(
                                false,
                                "rclone.exe not found on PATH or in the usual install folders."
                                    .to_string(),
                            );
                            return;
                        };
                        if self.cfg.rclone_path.as_deref() != Some(rclone.as_str()) {
                            self.cfg.rclone_path = Some(rclone.clone());
                            let _ = save_config(&self.cfg);
                        }
                        let label = v.provider_label.clone();
                        let kind = FlowKind::AddConnect {
                            letter: v.letter.clone(),
                            volume: v.volume.clone(),
                            backend: v.backend.clone(),
                            provider_label: label.clone(),
                            auth: v.auth.clone(),
                        };
                        let waiting = format!(
                            "Waiting for {} sign-in for '{}'...",
                            label, v.remote
                        );
                        self.begin_oauth(
                            &rclone,
                            &v.remote,
                            label,
                            args,
                            kind,
                            waiting,
                            Some(form),
                        );
                    }
                    PrecheckOutcome::NeedsReconnect => {
                        let Some(rclone) = rclone else {
                            self.set_msg(
                                false,
                                "rclone.exe not found on PATH or in the usual install folders."
                                    .to_string(),
                            );
                            return;
                        };
                        if self.cfg.rclone_path.as_deref() != Some(rclone.as_str()) {
                            self.cfg.rclone_path = Some(rclone.clone());
                            let _ = save_config(&self.cfg);
                        }
                        let args: Vec<String> = vec![
                            "config".into(),
                            "reconnect".into(),
                            format!("{}:", v.remote),
                            "--ask-password=false".into(),
                        ];
                        let label = v.provider_label.clone();
                        let kind = FlowKind::AddConnect {
                            letter: v.letter.clone(),
                            volume: v.volume.clone(),
                            backend: v.backend.clone(),
                            provider_label: label.clone(),
                            auth: v.auth.clone(),
                        };
                        let waiting = format!(
                            "Remote '{}' exists but is not signed in - waiting for {} sign-in...",
                            v.remote, label
                        );
                        self.begin_oauth(
                            &rclone,
                            &v.remote,
                            label,
                            args,
                            kind,
                            waiting,
                            Some(form),
                        );
                    }
                }
            }
            JobOutcome::ClientLoaded { idx, remote, result } => {
                if let Some(form) = self.edit_form.as_mut() {
                    if form.idx == idx && form.remote == remote {
                        form.client_loading = false;
                        match result {
                            Ok(info) => {
                                let (id, has_secret) = info.unwrap_or((None, false));
                                form.existing_client_id = id.clone();
                                form.has_stored_secret = has_secret;
                                if !form.client_id_edited {
                                    form.client_id = id.unwrap_or_default();
                                }
                                form.client_load_err = None;
                            }
                            Err(e) => {
                                form.client_load_err = Some(e);
                            }
                        }
                    }
                }
            }
            JobOutcome::ClientUpdated { form, result } => match result {
                Err(msg) => {
                    let mut f = form;
                    f.error = msg;
                    f.invalid_field = None;
                    self.edit_form = Some(f);
                }
                Ok(_) => {
                    let mut form = form;
                    if !self.apply_edit_config(&mut form) {
                        self.edit_form = Some(form);
                        return;
                    }
                    let idx = form.idx;
                    let remote = form.remote.clone();
                    self.edit_form = None;
                    let mounted = pid_for_remote(&self.mounts, &remote).is_some();
                    self.start_reconnect(idx);
                    if self.oauth.is_some() {
                        let suffix = if mounted {
                            " Turn the mount off and on again so the running mount picks up the new credentials."
                        } else {
                            ""
                        };
                        self.set_msg(
                            true,
                            format!(
                                "Client credentials updated for '{}'; signing in...{}",
                                remote, suffix
                            ),
                        );
                    }
                }
            },
        }
    }

    fn begin_oauth(
        &mut self,
        rclone: &str,
        remote: &str,
        provider_label: String,
        args: Vec<String>,
        kind: FlowKind,
        waiting_msg: String,
        form_on_err: Option<AddForm>,
    ) {
        let log_path = base_dir().join(format!("oauth_{}.log", remote));
        match spawn_oauth(rclone, &args, &log_path) {
            Ok((child, stdin)) => {
                self.oauth_pid.store(child.id(), Ordering::SeqCst);
                self.oauth = Some(OAuthFlow {
                    kind,
                    remote: remote.to_string(),
                    provider_label,
                    child,
                    stdin: Some(stdin),
                    log_path,
                    note: String::new(),
                });
                self.set_msg(true, waiting_msg);
            }
            Err(e) => match form_on_err {
                Some(mut f) => {
                    f.step = AddStep::Configure;
                    f.error = format!("Could not start rclone: {}", e);
                    self.add_form = Some(f);
                }
                None => self.set_msg(false, format!("Could not start rclone: {}", e)),
            },
        }
    }

    fn gui_status(&self, acc: &Account) -> (String, egui::Color32) {
        if let Some(pid) = pid_for_remote(&self.mounts, &acc.remote) {
            (format!("Running · PID {}", pid), UI_GREEN)
        } else if acc.enabled {
            ("Stopped".to_string(), UI_AMBER)
        } else {
            ("Off".to_string(), UI_MUTED)
        }
    }

    fn open_add_form(&mut self) {
        if self.oauth.is_some() {
            return;
        }
        let letter = first_free_letter(&self.cfg);
        self.add_form = Some(AddForm {
            step: AddStep::PickProvider,
            search: String::new(),
            category: "All".to_string(),
            catalog_idx: None,
            remote: String::new(),
            letter,
            volume: String::new(),
            remote_edited: false,
            values: BTreeMap::new(),
            preset_name: String::new(),
            error: String::new(),
            invalid_field: None,
        });
    }

    fn show_add_window(&mut self, ctx: &egui::Context) {
        let mut open = true;
        let mut submit = false;
        let mut cancel = false;
        let mut save_preset = false;
        let mut delete_preset = false;
        let mut delete_any: Option<(String, String)> = None;
        let mut back = false;
        let mut pick: Option<usize> = None;
        let busy = self.busy.is_some();
        let catalog = providers::catalog_entries();
        let presets_all: Vec<OAuthPreset> = self.presets.clone();
        let Some(form) = self.add_form.as_mut() else {
            return;
        };
        let entry = form.catalog_idx.and_then(|i| catalog.get(i)).copied();
        let backend_name = entry.map(|e| e.backend).unwrap_or("");
        let is_oauth = entry
            .map(|e| e.auth == providers::AuthKind::OAuth)
            .unwrap_or(false);
        let fields: Vec<providers::FieldSpec> = match (entry, providers::backend(backend_name)) {
            (Some(e), Some(meta)) => providers::build_fields(meta, e.presets, &form.values),
            _ => Vec::new(),
        };
        let backend_presets: Vec<OAuthPreset> = presets_all
            .iter()
            .filter(|p| p.backend.trim().eq_ignore_ascii_case(backend_name))
            .cloned()
            .collect();
        let title = match form.step {
            AddStep::PickProvider => "Add account — choose provider".to_string(),
            AddStep::Configure => match entry {
                Some(e) => format!("Add {} account", e.display),
                None => "Add account".to_string(),
            },
        };
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .default_size([720.0, 600.0])
            .min_width(700.0)
            .max_width(720.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .open(&mut open)
            .show(ctx, |ui| {
                ui.set_width(688.0);
                match form.step {
                    AddStep::PickProvider => {
                        ui.add(
                            egui::TextEdit::singleline(&mut form.search)
                                .desired_width(f32::INFINITY)
                                .hint_text("Search providers (e.g. S3, Dropbox, SFTP)"),
                        );
                        ui.add_space(2.0);
                        ui.horizontal_wrapped(|ui| {
                            for chip_lbl in providers::CATEGORY_CHIPS {
                                let selected = form.category == *chip_lbl;
                                let btn = if selected {
                                    egui::Button::new(
                                        egui::RichText::new(*chip_lbl)
                                            .color(egui::Color32::WHITE)
                                            .strong(),
                                    )
                                    .fill(UI_ACCENT)
                                    .stroke(egui::Stroke::NONE)
                                } else {
                                    egui::Button::new(
                                        egui::RichText::new(*chip_lbl).color(UI_TEXT),
                                    )
                                    .fill(UI_CARD_HOVER)
                                    .stroke(egui::Stroke::new(1.0, UI_BORDER))
                                };
                                if ui.add(btn).clicked() {
                                    form.category = (*chip_lbl).to_string();
                                }
                            }
                        });
                        let shown = catalog
                            .iter()
                            .filter(|e| {
                                providers::matches_filter(e, &form.search, &form.category)
                            })
                            .count();
                        let count_text = if shown == catalog.len() {
                            format!("{} providers", catalog.len())
                        } else {
                            format!("{} of {} providers", shown, catalog.len())
                        };
                        ui.label(egui::RichText::new(count_text).color(UI_MUTED).size(11.5));
                        egui::ScrollArea::vertical()
                            .id_salt("provider_picker")
                            .max_height(430.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                for (idx, e) in catalog.iter().enumerate() {
                                    if !providers::matches_filter(e, &form.search, &form.category)
                                    {
                                        continue;
                                    }
                                    let selected = form.catalog_idx == Some(idx);
                                    let has_note = !e.note.trim().is_empty();
                                    let row_h = if has_note { 58.0 } else { 38.0 };
                                    let width = ui.available_width();
                                    let (rect, resp) = ui.allocate_exact_size(
                                        egui::vec2(width, row_h),
                                        egui::Sense::click(),
                                    );
                                    let resp =
                                        resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                                    let fill = if selected {
                                        tint(UI_ACCENT, UI_CARD, 0.16)
                                    } else if resp.hovered() {
                                        UI_CARD_HOVER
                                    } else {
                                        UI_CARD
                                    };
                                    let stroke = if selected {
                                        egui::Stroke::new(1.0, UI_ACCENT)
                                    } else if resp.hovered() {
                                        egui::Stroke::new(1.0, UI_MUTED)
                                    } else {
                                        egui::Stroke::new(1.0, UI_BORDER)
                                    };
                                    ui.painter().rect(
                                        rect,
                                        egui::CornerRadius::same(8),
                                        fill,
                                        stroke,
                                        egui::StrokeKind::Inside,
                                    );
                                    let mut child = ui.new_child(
                                        egui::UiBuilder::new()
                                            .max_rect(rect.shrink2(egui::vec2(10.0, 6.0)))
                                            .layout(egui::Layout::top_down(egui::Align::LEFT)),
                                    );
                                    child.spacing_mut().item_spacing.y = 2.0;
                                    child.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new(e.display)
                                                .color(UI_TEXT)
                                                .strong()
                                                .size(14.5),
                                        );
                                        auth_chip(ui, e.auth);
                                        if e.category == providers::Category::Extra {
                                            chip(
                                                ui,
                                                "Extra",
                                                UI_AMBER,
                                                tint(UI_AMBER, UI_CARD, 0.16),
                                            );
                                        }
                                        ui.label(
                                            egui::RichText::new(e.category.label())
                                                .color(UI_MUTED)
                                                .size(11.0),
                                        );
                                    });
                                    if has_note {
                                        child.label(
                                            egui::RichText::new(clamp_chars(e.note, 104))
                                                .color(UI_MUTED)
                                                .size(11.5),
                                        );
                                    }
                                    if resp.clicked() {
                                        pick = Some(idx);
                                    }
                                    ui.add_space(6.0);
                                }
                            });
                        if !form.error.is_empty() {
                            ui.add_space(4.0);
                            status_banner(ui, false, form.error.as_str());
                        }
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if secondary_button(ui, true, "Cancel").clicked() {
                                cancel = true;
                            }
                        });
                    }
                    AddStep::Configure => {
                        let Some(e) = entry else {
                            form.step = AddStep::PickProvider;
                            return;
                        };
                        ui.horizontal(|ui| {
                            if secondary_button(ui, true, "← Providers").clicked() {
                                back = true;
                            }
                            ui.add_space(2.0);
                            ui.label(
                                egui::RichText::new(e.display)
                                    .color(UI_TEXT)
                                    .strong()
                                    .size(20.0),
                            );
                        });
                        ui.horizontal_wrapped(|ui| {
                            auth_chip(ui, e.auth);
                            category_chip(ui, e.category);
                            chip(
                                ui,
                                &format!("backend: {}", e.backend),
                                UI_MUTED,
                                UI_CARD_HOVER,
                            );
                            if !e.hint_url.is_empty() {
                                ui.hyperlink_to(
                                    egui::RichText::new("Setup page").color(UI_ACCENT).size(12.0),
                                    e.hint_url,
                                );
                            }
                        });
                        if !e.note.is_empty() {
                            ui.label(egui::RichText::new(e.note).color(UI_MUTED).size(11.5));
                        }
                        ui.add_space(4.0);
                        let invalid_field = form.invalid_field.clone();
                        let invalid = invalid_field.as_deref();
                        egui::ScrollArea::vertical()
                            .id_salt("add_fields_scroll")
                            .max_height(380.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                section_card(ui, "Mount", |ui| {
                                    let remote_bad = invalid == Some("remote");
                                    show_plain_label(
                                        ui,
                                        "Remote name",
                                        true,
                                        remote_bad,
                                        "rclone remote name: letters, digits, '_' and '-'.",
                                    );
                                    ui.label(
                                        egui::RichText::new("Letters, digits, '_' and '-'.")
                                            .color(UI_MUTED)
                                            .size(11.0),
                                    );
                                    show_with_invalid(ui, remote_bad, |ui| {
                                        let resp = ui.add(
                                            egui::TextEdit::singleline(&mut form.remote)
                                                .desired_width(400.0),
                                        );
                                        if resp.changed() {
                                            form.remote_edited = true;
                                        }
                                    });
                                    ui.add_space(2.0);
                                    let letter_bad = invalid == Some("letter");
                                    show_plain_label(
                                        ui,
                                        "Drive letter",
                                        true,
                                        letter_bad,
                                        "Single Windows drive letter, e.g. G.",
                                    );
                                    ui.label(
                                        egui::RichText::new("Single letter A–Z.")
                                            .color(UI_MUTED)
                                            .size(11.0),
                                    );
                                    show_with_invalid(ui, letter_bad, |ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut form.letter)
                                                .desired_width(52.0)
                                                .char_limit(2),
                                        );
                                    });
                                    ui.add_space(2.0);
                                    show_plain_label(ui, "Volume name", false, false, "");
                                    ui.label(
                                        egui::RichText::new(
                                            "Shown in File Explorer; defaults to the provider name.",
                                        )
                                        .color(UI_MUTED)
                                        .size(11.0),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut form.volume)
                                            .desired_width(400.0),
                                    );
                                });
                                ui.add_space(8.0);
                                section_card(
                                    ui,
                                    if is_oauth { "Sign in" } else { "Connection" },
                                    |ui| {
                                        let normal: Vec<&providers::FieldSpec> =
                                            fields.iter().filter(|f| !f.advanced).collect();
                                        let advanced: Vec<&providers::FieldSpec> =
                                            fields.iter().filter(|f| f.advanced).collect();
                                        if normal.is_empty() {
                                            ui.label(
                                                egui::RichText::new(
                                                    "No extra connection options for this provider.",
                                                )
                                                .color(UI_MUTED)
                                                .size(11.5),
                                            );
                                        }
                                        for field in &normal {
                                            show_field_row(
                                                ui,
                                                field,
                                                &mut form.values,
                                                invalid,
                                            );
                                        }
                                        if !is_oauth && !advanced.is_empty() {
                                            egui::CollapsingHeader::new(format!(
                                                "Advanced options ({})",
                                                advanced.len()
                                            ))
                                            .id_salt("add_advanced_fields")
                                            .show(ui, |ui| {
                                                for field in &advanced {
                                                    show_field_row(
                                                        ui,
                                                        field,
                                                        &mut form.values,
                                                        invalid,
                                                    );
                                                }
                                            });
                                        }
                                    },
                                );
                                if is_oauth {
                                    ui.add_space(8.0);
                                    section_card(
                                        ui,
                                        &format!("{} OAuth client preset", e.display),
                                        |ui| {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    egui::RichText::new("Saved preset")
                                                        .color(UI_TEXT)
                                                        .size(12.5),
                                                );
                                                let selected_name = {
                                                    let t = form.preset_name.trim();
                                                    if t.is_empty() {
                                                        "None".to_string()
                                                    } else {
                                                        t.to_string()
                                                    }
                                                };
                                                egui::ComboBox::from_id_salt("add_oauth_preset")
                                                    .width(220.0)
                                                    .selected_text(selected_name)
                                                    .show_ui(ui, |ui| {
                                                        ui.selectable_value(
                                                            &mut form.preset_name,
                                                            String::new(),
                                                            "None",
                                                        );
                                                        for p in &backend_presets {
                                                            let chosen = ui
                                                                .selectable_value(
                                                                    &mut form.preset_name,
                                                                    p.name.clone(),
                                                                    p.name.as_str(),
                                                                )
                                                                .clicked();
                                                            if chosen {
                                                                form.values.insert(
                                                                    "client_id".to_string(),
                                                                    p.client_id.clone(),
                                                                );
                                                                form.values.insert(
                                                                    "client_secret".to_string(),
                                                                    p.client_secret.clone(),
                                                                );
                                                            }
                                                        }
                                                    });
                                            });
                                            ui.add_space(2.0);
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    egui::RichText::new("Preset name")
                                                        .color(UI_TEXT)
                                                        .size(12.5),
                                                );
                                                ui.add(
                                                    egui::TextEdit::singleline(
                                                        &mut form.preset_name,
                                                    )
                                                    .char_limit(64)
                                                    .desired_width(220.0),
                                                );
                                            });
                                            let client_id = form
                                                .values
                                                .get("client_id")
                                                .map(|s| s.trim().to_string())
                                                .unwrap_or_default();
                                            let can_save = !busy
                                                && !form.preset_name.trim().is_empty()
                                                && !client_id.is_empty();
                                            let can_delete = !busy
                                                && find_preset(
                                                    &presets_all,
                                                    backend_name,
                                                    &form.preset_name,
                                                )
                                                .is_some();
                                            ui.horizontal(|ui| {
                                                if secondary_button(ui, can_save, "Save preset")
                                                    .clicked()
                                                {
                                                    save_preset = true;
                                                }
                                                if danger_button(ui, can_delete, "Delete preset")
                                                    .clicked()
                                                {
                                                    delete_preset = true;
                                                }
                                            });
                                            ui.label(
                                                egui::RichText::new(
                                                    "If Client ID/secret are empty, rclone's built-in defaults are used.",
                                                )
                                                .color(UI_MUTED)
                                                .size(11.0),
                                            );
                                            ui.add_space(6.0);
                                            if presets_all.is_empty() {
                                                ui.label(
                                                    egui::RichText::new("No saved presets.")
                                                        .color(UI_MUTED)
                                                        .size(11.0),
                                                );
                                            } else {
                                                egui::CollapsingHeader::new(format!(
                                                    "Saved presets ({})",
                                                    presets_all.len()
                                                ))
                                                .id_salt("add_all_presets")
                                                .default_open(true)
                                                .show(ui, |ui| {
                                                    egui::ScrollArea::vertical()
                                                        .id_salt("add_all_presets_scroll")
                                                        .max_height(120.0)
                                                        .auto_shrink([false, true])
                                                        .show(ui, |ui| {
                                                            for p in &presets_all {
                                                                ui.horizontal(|ui| {
                                                                    ui.label(
                                                                        egui::RichText::new(
                                                                            p.name.as_str(),
                                                                        )
                                                                        .color(UI_TEXT)
                                                                        .strong()
                                                                        .size(12.0),
                                                                    );
                                                                    ui.label(
                                                                        egui::RichText::new(format!(
                                                                            "· {}",
                                                                            p.backend
                                                                        ))
                                                                        .color(UI_MUTED)
                                                                        .size(11.0),
                                                                    );
                                                                    ui.with_layout(
                                                                        egui::Layout::right_to_left(
                                                                            egui::Align::Center,
                                                                        ),
                                                                        |ui| {
                                                                            if danger_button(
                                                                                ui,
                                                                                !busy,
                                                                                "Delete",
                                                                            )
                                                                            .clicked()
                                                                            {
                                                                                delete_any = Some((
                                                                                    p.backend
                                                                                        .clone(),
                                                                                    p.name.clone(),
                                                                                ));
                                                                            }
                                                                        },
                                                                    );
                                                                });
                                                            }
                                                        });
                                                });
                                            }
                                        },
                                    );
                                }
                            });
                        if !form.error.is_empty() {
                            ui.add_space(4.0);
                            status_banner(ui, false, form.error.as_str());
                        }
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if primary_button(ui, !busy, "Add account").clicked() {
                                submit = true;
                            }
                            if secondary_button(ui, true, "Cancel").clicked() {
                                cancel = true;
                            }
                        });
                    }
                }
            });
        if let Some(idx) = pick {
            let e = catalog[idx];
            let suggested = unique_remote_name(&self.cfg, &providers::entry_slug(&e));
            if let Some(form) = self.add_form.as_mut() {
                form.catalog_idx = Some(idx);
                form.step = AddStep::Configure;
                form.remote = suggested;
                form.volume = e.display.to_string();
                form.remote_edited = false;
                form.values = e
                    .presets
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                    .collect();
                form.preset_name.clear();
                form.error.clear();
                form.invalid_field = None;
            }
        }
        if back {
            if let Some(form) = self.add_form.as_mut() {
                form.step = AddStep::PickProvider;
                form.error.clear();
                form.invalid_field = None;
            }
        }
        if cancel || !open {
            self.add_form = None;
            return;
        }
        if save_preset && !busy {
            self.save_preset_from_form();
        }
        if delete_preset && !busy {
            self.delete_preset_from_form();
        }
        if let Some((backend, name)) = delete_any {
            if !busy {
                self.delete_preset_any(&backend, &name);
            }
        }
        if submit && !busy {
            if let Some(form) = self.add_form.take() {
                self.submit_add_form(form);
            }
        }
    }

    // Persist the current form's credentials under the typed preset name.
    // Never submits the account; never logs or echoes credentials.
    fn save_preset_from_form(&mut self) {
        let backend = match self
            .add_form
            .as_ref()
            .and_then(|f| f.catalog_idx)
            .and_then(|i| providers::catalog_entries().get(i))
        {
            Some(e) => e.backend.to_string(),
            None => return,
        };
        let Some(form) = self.add_form.as_mut() else {
            return;
        };
        let name = form.preset_name.trim().to_string();
        let client_id = form.values.get("client_id").cloned().unwrap_or_default();
        let client_secret = form.values.get("client_secret").cloned().unwrap_or_default();
        let mut next = self.presets.clone();
        match upsert_preset(&mut next, &backend, &name, &client_id, &client_secret) {
            Ok(()) => {}
            Err(e) => {
                form.error = e;
                return;
            }
        }
        match save_presets(&next) {
            Ok(()) => {
                self.presets = next;
                form.error.clear();
                self.set_msg(true, format!("Preset '{}' saved.", name));
            }
            Err(e) => {
                form.error = format!("Could not save preset: {}", e);
            }
        }
    }

    /// Shared delete path: remove a saved preset for any backend and persist
    /// the presets file. Used by the form's Delete button and the all-presets list.
    fn delete_preset_saved(&mut self, backend: &str, name: &str) -> Result<(), String> {
        let name = name.trim();
        let mut next = self.presets.clone();
        if !remove_preset(&mut next, backend, name) {
            return Err(format!("No preset named '{}'.", name));
        }
        save_presets(&next).map_err(|e| format!("Could not delete preset: {}", e))?;
        self.presets = next;
        Ok(())
    }

    /// Present the outcome of `delete_preset_saved`: clear a matching selection
    /// on success, or surface the error in the form (banner if it is closed).
    fn finish_preset_delete(&mut self, backend: &str, name: &str, res: Result<(), String>) {
        let name = name.trim();
        match res {
            Ok(()) => {
                let current_backend = self
                    .add_form
                    .as_ref()
                    .and_then(|f| f.catalog_idx)
                    .and_then(|i| providers::catalog_entries().get(i))
                    .map(|e| e.backend.to_string());
                if let Some(form) = self.add_form.as_mut() {
                    form.error.clear();
                    let same_backend = current_backend
                        .as_deref()
                        .map(|b| b.eq_ignore_ascii_case(backend))
                        .unwrap_or(false);
                    if same_backend && form.preset_name.trim().eq_ignore_ascii_case(name) {
                        form.preset_name.clear();
                    }
                }
                self.set_msg(true, format!("Preset '{}' deleted.", name));
            }
            Err(e) => {
                if let Some(form) = self.add_form.as_mut() {
                    form.error = e;
                } else {
                    self.set_msg(false, e);
                }
            }
        }
    }

    /// Delete a saved preset for any backend (all-presets list).
    fn delete_preset_any(&mut self, backend: &str, name: &str) {
        let res = self.delete_preset_saved(backend, name);
        self.finish_preset_delete(backend, name, res);
    }

    fn delete_preset_from_form(&mut self) {
        let backend = match self
            .add_form
            .as_ref()
            .and_then(|f| f.catalog_idx)
            .and_then(|i| providers::catalog_entries().get(i))
        {
            Some(e) => e.backend.to_string(),
            None => return,
        };
        let name = match self.add_form.as_ref() {
            Some(form) => form.preset_name.trim().to_string(),
            None => return,
        };
        let res = self.delete_preset_saved(&backend, &name);
        self.finish_preset_delete(&backend, &name, res);
    }

    fn submit_add_form(&mut self, form: AddForm) {
        if self.busy.is_some() {
            self.add_form = Some(form);
            return;
        }
        let v = match validate_add(&self.cfg, &form) {
            Ok(v) => v,
            Err((msg, field)) => {
                let mut f = form;
                f.step = AddStep::Configure;
                f.error = msg;
                f.invalid_field = field;
                self.add_form = Some(f);
                return;
            }
        };
        // Remote precheck/create runs on the worker thread.
        let rclone_path = self.cfg.rclone_path.clone();
        let label = format!("Checking '{}'...", v.remote);
        self.enqueue(
            Job::AddPrecheck {
                form,
                v,
                rclone_path,
            },
            label,
        );
    }

    fn open_edit_form(&mut self, idx: usize) {
        if self.closing.load(Ordering::SeqCst)
            || self.busy.is_some()
            || self.oauth.is_some()
            || self.edit_form.is_some()
            || idx >= self.cfg.accounts.len()
        {
            return;
        }
        let (remote, letter, volume, is_oauth) = {
            let acc = &self.cfg.accounts[idx];
            (
                acc.remote.clone(),
                acc.drive_letter.clone(),
                acc.volume_name.clone(),
                acc.auth.eq_ignore_ascii_case("oauth"),
            )
        };
        self.edit_form = Some(EditForm {
            idx,
            remote: remote.clone(),
            letter,
            volume,
            is_oauth,
            client_id: String::new(),
            client_id_edited: false,
            existing_client_id: None,
            client_secret: String::new(),
            has_stored_secret: false,
            client_loading: is_oauth,
            client_load_err: None,
            error: String::new(),
            invalid_field: None,
        });
        if is_oauth {
            let rclone_path = self.cfg.rclone_path.clone();
            self.enqueue(
                Job::LoadClient {
                    idx,
                    remote,
                    rclone_path,
                },
                "Reading rclone config...".to_string(),
            );
        }
    }

    fn show_edit_window(&mut self, ctx: &egui::Context) {
        let mut open = true;
        let mut save = false;
        let mut cancel = false;
        let busy = self.busy.is_some();
        let Some(form) = self.edit_form.as_mut() else {
            return;
        };
        let is_oauth = form.is_oauth;
        let form_width = if is_oauth { 480.0 } else { 440.0 };
        let field_width = if is_oauth { 440.0 } else { 400.0 };
        let client_field_width = 380.0;
        egui::Window::new(format!("Edit {}", form.remote))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .open(&mut open)
            .show(ctx, |ui| {
                ui.set_width(form_width);
                show_plain_label(ui, "Remote", false, false, "");
                ui.label(
                    egui::RichText::new(form.remote.as_str())
                        .color(UI_MUTED)
                        .size(12.5),
                );
                ui.add_space(2.0);
                let invalid = form.invalid_field.as_deref();
                let letter_bad = invalid == Some("letter");
                show_plain_label(
                    ui,
                    "Drive letter",
                    true,
                    letter_bad,
                    "Single Windows drive letter, e.g. G.",
                );
                ui.label(
                    egui::RichText::new("Single letter A–Z.")
                        .color(UI_MUTED)
                        .size(11.0),
                );
                show_with_invalid(ui, letter_bad, |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut form.letter)
                            .desired_width(52.0)
                            .char_limit(2),
                    );
                });
                ui.add_space(2.0);
                show_plain_label(ui, "Volume name", false, false, "");
                ui.label(
                    egui::RichText::new(
                        "Shown in File Explorer; defaults to the provider name.",
                    )
                    .color(UI_MUTED)
                    .size(11.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut form.volume).desired_width(field_width),
                );
                if is_oauth {
                    ui.add_space(6.0);
                    let id_bad = invalid == Some("client_id");
                    let secret_bad = invalid == Some("client_secret");
                    let has_stored_secret = form.has_stored_secret;
                    section_card(ui, "OAuth client", |ui| {
                        show_plain_label(ui, "Client ID", false, id_bad, "");
                        let id_resp = show_with_invalid(ui, id_bad, |ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut form.client_id)
                                    .desired_width(client_field_width),
                            )
                        });
                        if id_resp.changed() {
                            form.client_id_edited = true;
                        }
                        if form.client_loading {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.add_space(4.0);
                                ui.label(
                                    egui::RichText::new("Reading current client ID…")
                                        .color(UI_MUTED)
                                        .size(11.5),
                                );
                            });
                        }
                        if let Some(err) = form.client_load_err.as_deref() {
                            ui.label(
                                egui::RichText::new(err).color(UI_RED).size(11.0),
                            );
                        }
                        ui.add_space(2.0);
                        show_plain_label(ui, "Client secret", false, secret_bad, "");
                        show_with_invalid(ui, secret_bad, |ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut form.client_secret)
                                    .password(true)
                                    .desired_width(client_field_width)
                                    .hint_text(if has_stored_secret {
                                        "Leave blank to keep current secret"
                                    } else {
                                        "Enter client secret"
                                    }),
                            );
                        });
                        ui.label(
                            egui::RichText::new(
                                "Stored in rclone's config for this remote. Leave the secret blank to keep the current one. Saving new credentials starts Reconnect.",
                            )
                            .color(UI_MUTED)
                            .size(11.0),
                        );
                    });
                }
                if !form.error.is_empty() {
                    ui.add_space(4.0);
                    status_banner(ui, false, form.error.as_str());
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if primary_button(ui, !busy && !form.client_loading, "Save").clicked() {
                        save = true;
                    }
                    if secondary_button(ui, true, "Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        if cancel || !open {
            self.edit_form = None;
            return;
        }
        if save && !busy {
            if let Some(form) = self.edit_form.take() {
                self.submit_edit_form(form);
            }
        }
    }

    /// Validate the form's letter/volume against the current config, apply any
    /// change to `self.cfg` and save. On error the form's `error` field is set
    /// and the config is left untouched. Returns false when the edit cannot be
    /// applied; true also when there was nothing to change.
    fn apply_edit_config(&mut self, form: &mut EditForm) -> bool {
        let idx = form.idx;
        if idx >= self.cfg.accounts.len() || self.cfg.accounts[idx].remote != form.remote {
            form.error = "Account changed or removed; edit cancelled.".to_string();
            form.invalid_field = None;
            return false;
        }
        let (new_letter, new_volume) =
            match validate_edit(&self.cfg, idx, &form.letter, &form.volume) {
                Ok(v) => v,
                Err((msg, field)) => {
                    form.error = msg;
                    form.invalid_field = field;
                    return false;
                }
            };
        let old_letter = self.cfg.accounts[idx].drive_letter.clone();
        let old_volume = self.cfg.accounts[idx].volume_name.clone();
        let letter_changed =
            old_letter.trim().to_ascii_uppercase() != new_letter.trim().to_ascii_uppercase();
        let volume_changed = effective_volume(&self.cfg.accounts[idx]) != new_volume;
        if !letter_changed && !volume_changed {
            return true;
        }
        self.cfg.accounts[idx].drive_letter = new_letter;
        self.cfg.accounts[idx].volume_name = new_volume;
        if let Err(e) = save_config(&self.cfg) {
            self.cfg.accounts[idx].drive_letter = old_letter;
            self.cfg.accounts[idx].volume_name = old_volume;
            form.error = format!("Could not save config: {}", e);
            form.invalid_field = None;
            return false;
        }
        true
    }

    fn submit_edit_form(&mut self, form: EditForm) {
        if self.busy.is_some() {
            self.edit_form = Some(form);
            return;
        }
        let idx = form.idx;
        if idx >= self.cfg.accounts.len() || self.cfg.accounts[idx].remote != form.remote {
            self.edit_form = None;
            self.set_msg(
                false,
                "Account changed or removed; edit cancelled.".to_string(),
            );
            return;
        }
        let (new_letter, new_volume) =
            match validate_edit(&self.cfg, idx, &form.letter, &form.volume) {
                Ok(v) => v,
                Err((msg, field)) => {
                    let mut f = form;
                    f.error = msg;
                    f.invalid_field = field;
                    self.edit_form = Some(f);
                    return;
                }
            };
        let client_edit = if form.is_oauth {
            match resolve_client_edit(
                form.existing_client_id.as_deref(),
                &form.client_id,
                &form.client_secret,
            ) {
                Ok(c) => c,
                Err((msg, field)) => {
                    let mut f = form;
                    f.error = msg;
                    f.invalid_field = field;
                    self.edit_form = Some(f);
                    return;
                }
            }
        } else {
            ClientEdit {
                client_id: None,
                client_secret: None,
            }
        };
        let creds_changed = client_edit.client_id.is_some() || client_edit.client_secret.is_some();
        let remote = self.cfg.accounts[idx].remote.clone();
        let old_letter = self.cfg.accounts[idx].drive_letter.clone();
        let letter_changed =
            old_letter.trim().to_ascii_uppercase() != new_letter.trim().to_ascii_uppercase();
        let volume_changed = effective_volume(&self.cfg.accounts[idx]) != new_volume;
        if !letter_changed && !volume_changed && !creds_changed {
            self.edit_form = None;
            self.set_msg(true, "No changes.".to_string());
            return;
        }
        if creds_changed {
            let rclone_path = self.cfg.rclone_path.clone();
            self.enqueue(
                Job::UpdateClient {
                    form,
                    client_id: client_edit.client_id,
                    client_secret: client_edit.client_secret,
                    rclone_path,
                },
                "Updating OAuth client...".to_string(),
            );
            return;
        }
        let mut form = form;
        if !self.apply_edit_config(&mut form) {
            self.edit_form = Some(form);
            return;
        }
        self.edit_form = None;
        let mounted = pid_for_remote(&self.mounts, &remote).is_some();
        if mounted {
            self.set_msg(
                false,
                format!(
                    "Saved. Turn '{}' off and on again to apply the new settings.",
                    remote
                ),
            );
        } else {
            self.enqueue_sync(SyncCtx::Edited(remote.clone()));
            self.set_msg(true, format!("Updated '{}'.", remote));
        }
    }

    fn start_reconnect(&mut self, idx: usize) {
        if self.oauth.is_some() || idx >= self.cfg.accounts.len() {
            return;
        }
        let acc = self.cfg.accounts[idx].clone();
        if !acc.auth.eq_ignore_ascii_case("oauth") {
            return;
        }
        // rclone_path is populated by the Startup job; do not resolve processes on the UI thread.
        let rclone = match self
            .cfg
            .rclone_path
            .clone()
            .filter(|p| Path::new(p).is_file())
        {
            Some(p) => p,
            None => {
                self.set_msg(false, "rclone.exe not found on PATH or in the usual install folders.".to_string());
                return;
            }
        };
        let args: Vec<String> = vec![
            "config".into(),
            "reconnect".into(),
            format!("{}:", acc.remote),
            "--ask-password=false".into(),
        ];
        let log_path = base_dir().join(format!("oauth_{}.log", acc.remote));
        match spawn_oauth(&rclone, &args, &log_path) {
            Ok((child, stdin)) => {
                self.oauth_pid.store(child.id(), Ordering::SeqCst);
                self.oauth = Some(OAuthFlow {
                    kind: FlowKind::Reconnect,
                    remote: acc.remote.clone(),
                    provider_label: acc.provider_label.clone(),
                    child,
                    stdin: Some(stdin),
                    log_path,
                    note: String::new(),
                });
                self.set_msg(
                    true,
                    format!(
                        "Waiting for {} sign-in for '{}'...",
                        acc.provider_label, acc.remote
                    ),
                );
            }
            Err(e) => {
                self.set_msg(false, format!("Could not start rclone reconnect: {}", e));
            }
        }
    }

    fn poll_oauth(&mut self, ctx: &egui::Context) {
        enum Done {
            Finished(std::process::ExitStatus),
            Failed(String),
        }
        let mut done: Option<Done> = None;
        if let Some(flow) = self.oauth.as_mut() {
            match flow.child.try_wait() {
                Ok(Some(status)) => done = Some(Done::Finished(status)),
                Ok(None) => {
                    ctx.request_repaint_after(Duration::from_millis(250));
                }
                Err(e) => done = Some(Done::Failed(e.to_string())),
            }
        }
        match done {
            None => {}
            Some(Done::Failed(e)) => {
                if let Some(mut flow) = self.oauth.take() {
                    self.oauth_pid.store(0, Ordering::SeqCst);
                    drop(flow.stdin.take());
                    let _ = flow.child.kill();
                    let _ = flow.child.wait();
                    let _ = fs::remove_file(&flow.log_path);
                    let msg = format!("Sign-in failed for '{}': {}", flow.remote, e);
                    log_lines("oauth: failed", &[msg.clone()]);
                    self.set_msg(false, msg);
                }
            }
            Some(Done::Finished(status)) => {
                let Some(mut flow) = self.oauth.take() else {
                    return;
                };
                self.oauth_pid.store(0, Ordering::SeqCst);
                drop(flow.stdin.take());
                let remote = flow.remote.clone();
                let log_path = flow.log_path.clone();
                if status.success() {
                    match flow.kind {
                        FlowKind::AddConnect {
                            letter,
                            volume,
                            backend,
                            provider_label,
                            auth,
                        } => {
                            self.cfg.accounts.push(Account {
                                backend,
                                provider_label,
                                auth,
                                remote: remote.clone(),
                                drive_letter: letter,
                                volume_name: volume,
                                enabled: false,
                                task_name: String::new(),
                                vfs_cache: false,
                            });
                            let _ = save_config(&self.cfg);
                            self.set_msg(true, format!("Signed in '{}'; setting up task...", remote));
                            self.enqueue_sync(SyncCtx::Added(remote.clone()));
                        }
                        FlowKind::Reconnect => {
                            self.set_msg(true, format!("Reconnected '{}'; syncing task...", remote));
                            self.enqueue_sync(SyncCtx::Reconnected(remote.clone()));
                        }
                    }
                    let _ = fs::remove_file(&log_path);
                } else {
                    let code = status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "unknown".to_string());
                    let last = credential_free_error_line(&read_log_tail(
                        &log_path,
                        ERROR_TAIL_MAX_BYTES,
                    ));
                    let msg = if last.is_empty() {
                        format!(
                            "Sign-in failed for '{}' (rclone exited with code {}).",
                            remote, code
                        )
                    } else {
                        let hint = if last.to_ascii_lowercase().contains("invalid_client") {
                            " — Google rejected the client_id/client_secret pair; fix it in Edit account or pick a valid preset."
                        } else {
                            ""
                        };
                        format!(
                            "Sign-in failed for '{}' (rclone exited with code {}): {}{}",
                            remote, code, last, hint
                        )
                    };
                    log_lines("oauth: failed", &[msg.clone()]);
                    let _ = fs::remove_file(&log_path);
                    self.set_msg(false, msg);
                }
                ctx.request_repaint();
            }
        }
    }

    fn show_oauth_window(&mut self, ctx: &egui::Context) {
        let mut open_url = false;
        let mut cancel = false;
        {
            let Some(flow) = self.oauth.as_mut() else {
                return;
            };
            egui::Window::new(format!("Sign in to {}", flow.provider_label))
                .collapsible(false)
                .resizable(false)
                .default_width(420.0)
                .min_width(400.0)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_width(392.0);
                    section_card(ui, "Browser sign-in", |ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(format!(
                                    "Waiting for {} sign-in for '{}'...",
                                    flow.provider_label, flow.remote
                                ))
                                .color(UI_TEXT)
                                .strong()
                                .size(13.5),
                            );
                        });
                        ui.add_space(2.0);
                        ui.label(
                            egui::RichText::new(
                                "A browser page should open to finish sign-in. If it does not, use the button below.",
                            )
                            .color(UI_MUTED)
                            .size(11.5),
                        );
                    });
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new("The failure reason is shown here if sign-in fails.")
                            .color(UI_MUTED)
                            .size(11.5),
                    );
                    if !flow.note.is_empty() {
                        ui.add_space(4.0);
                        egui::Frame::new()
                            .fill(tint(UI_AMBER, UI_CARD, 0.16))
                            .corner_radius(egui::CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(10, 5))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let (rect, _) = ui.allocate_exact_size(
                                        egui::vec2(8.0, 8.0),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter().circle_filled(rect.center(), 3.5, UI_AMBER);
                                    ui.add_space(1.0);
                                    ui.label(
                                        egui::RichText::new(flow.note.as_str())
                                            .color(UI_AMBER)
                                            .size(12.0),
                                    );
                                });
                            });
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, true, "Open sign-in page").clicked() {
                            open_url = true;
                        }
                        if secondary_button(ui, true, "Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });
            if open_url {
                let url = fs::read_to_string(&flow.log_path)
                    .ok()
                    .and_then(|t| first_signin_url(&t));
                match url {
                    Some(u) => {
                        if shell_open(&u) {
                            flow.note.clear();
                        } else {
                            flow.note = "Could not launch the browser for the sign-in URL.".to_string();
                        }
                    }
                    None => {
                        flow.note =
                            "No sign-in URL in the log yet. Wait a moment and try again.".to_string();
                    }
                }
            }
        }
        if cancel {
            if let Some(mut flow) = self.oauth.take() {
                self.oauth_pid.store(0, Ordering::SeqCst);
                drop(flow.stdin.take());
                let _ = flow.child.kill();
                let _ = flow.child.wait();
                let _ = fs::remove_file(&flow.log_path);
                self.set_msg(false, format!("Sign-in cancelled for '{}'.", flow.remote));
            }
        }
    }

    fn apply_row_action(&mut self, idx: usize, action: RowAction) {
        if self.closing.load(Ordering::SeqCst)
            || self.busy.is_some()
            || idx >= self.cfg.accounts.len()
        {
            return;
        }
        if self.edit_form.is_some() {
            return;
        }
        match action {
            RowAction::Toggle(on) => {
                if self.oauth.is_some() {
                    return;
                }
                let acc = self.cfg.accounts[idx].clone();
                let label = if on {
                    format!("Starting '{}'...", acc.remote)
                } else {
                    format!("Stopping '{}'...", acc.remote)
                };
                let job = if on {
                    Job::Start {
                        idx,
                        acc,
                        rclone: self.cfg.rclone_path.clone(),
                    }
                } else {
                    Job::Stop { idx, acc }
                };
                self.enqueue(job, label);
            }
            RowAction::Cache(on) => {
                if self.oauth.is_some() {
                    return;
                }
                let remote = self.cfg.accounts[idx].remote.clone();
                let mounted = pid_for_remote(&self.mounts, &remote).is_some();
                self.cfg.accounts[idx].vfs_cache = on;
                let _ = save_config(&self.cfg);
                if mounted {
                    self.set_msg(
                        false,
                        format!("Cache setting saved. Turn '{}' off and on again to apply it.", remote),
                    );
                } else {
                    self.enqueue_sync(SyncCtx::CacheChanged);
                    self.set_msg(true, format!("Cache setting for '{}' updated.", remote));
                }
            }
            RowAction::Edit => self.open_edit_form(idx),
            RowAction::Open => {
                let acc = self.cfg.accounts[idx].clone();
                let target = format!("{}:\\", acc.drive_letter);
                if !shell_open(&target) {
                    self.set_msg(false, format!("Could not open {}.", target));
                }
            }
            RowAction::Reconnect => {
                if self
                    .cfg
                    .accounts
                    .get(idx)
                    .map(|a| a.auth.eq_ignore_ascii_case("oauth"))
                    .unwrap_or(false)
                {
                    self.start_reconnect(idx);
                }
            }
            RowAction::Remove => {
                let acc = self.cfg.accounts[idx].clone();
                let label = format!("Removing '{}'...", acc.remote);
                self.enqueue(Job::Remove { idx, acc }, label);
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        if let Ok(handle) = frame.window_handle() {
            if let RawWindowHandle::Win32(win) = handle.as_raw() {
                self.hwnd.store(win.hwnd.get(), Ordering::SeqCst);
            }
        }

        if self.closing.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if !self.closing_hidden {
                self.closing_hidden = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                if let Some(tray) = self.tray.take() {
                    let _ = tray.set_visible(false);
                }
            }
            return;
        }

        if self.present_requested.swap(false, Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        let close_requested = ctx.input(|i| i.viewport().close_requested());
        if close_requested {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if should_hide_to_tray(self.tray.is_some(), self.cfg.disable_close_to_tray) {
                // Window X: hide to the notification area; mounts keep running.
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            } else {
                // No tray to restore from, or close-to-tray disabled: X performs full shutdown.
                if let Some(tray) = self.tray.take() {
                    let _ = tray.set_visible(false);
                    drop(tray);
                }
                begin_tray_shutdown(&self.closing, &self.oauth_pid, "window: close");
                self.closing_hidden = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                return;
            }
        }

        while let Ok(msg) = self.job_rx.try_recv() {
            match msg {
                WorkerMsg::Mounts(mounts) => self.mounts = mounts,
                WorkerMsg::Done(outcome) => self.apply_outcome(outcome),
            }
        }

        self.poll_oauth(ctx);

        if self.busy.is_some() {
            // Keep the spinner animating while the worker is busy.
            ctx.request_repaint_after(Duration::from_millis(100));
        }

        let busy = self.busy.is_some();
        let mut do_refresh = false;
        let top_frame = egui::Frame::new()
            .fill(UI_PANEL)
            .inner_margin(egui::Margin::symmetric(14, 10));
        egui::TopBottomPanel::top("top_panel")
            .frame(top_frame)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (badge_rect, _) =
                        ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
                    ui.painter().rect_filled(
                        badge_rect,
                        egui::CornerRadius::same(8),
                        UI_ACCENT,
                    );
                    ui.painter().text(
                        badge_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "M",
                        egui::FontId::proportional(17.0),
                        egui::Color32::WHITE,
                    );
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(
                            egui::RichText::new("MountStorage")
                                .color(UI_TEXT)
                                .strong()
                                .size(19.0),
                        );
                        ui.label(
                            egui::RichText::new("rclone mount manager")
                                .color(UI_MUTED)
                                .size(11.5),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary_button(ui, !busy, "Refresh").clicked() {
                            do_refresh = true;
                        }
                        if let Some(label) = self.busy.as_deref() {
                            ui.add_space(6.0);
                            ui.label(egui::RichText::new(label).color(UI_MUTED).size(12.0));
                            ui.spinner();
                        }
                    });
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let full_path = self
                        .cfg
                        .rclone_path
                        .clone()
                        .unwrap_or_else(|| "not found".to_string());
                    let shown = truncate_middle(&full_path, 48);
                    let path_resp = ui.label(
                        egui::RichText::new(format!("rclone: {}", shown))
                            .color(UI_MUTED)
                            .monospace()
                            .size(11.5),
                    );
                    let _ = path_resp.on_hover_text(format!("rclone: {}", full_path));
                    if !self.message.is_empty() {
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                status_banner_chars(ui, self.message_ok, self.message.as_str(), 64);
                            },
                        );
                    }
                });
            });

        let mut add_clicked = false;
        let mut tray_setting_changed: Option<bool> = None;
        let bottom_frame = egui::Frame::new()
            .fill(UI_PANEL)
            .inner_margin(egui::Margin::symmetric(14, 8));
        egui::TopBottomPanel::bottom("bottom_panel")
            .frame(bottom_frame)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let can_add = !busy
                        && self.oauth.is_none()
                        && self.add_form.is_none()
                        && self.edit_form.is_none();
                    if primary_button(ui, can_add, "+ Add account").clicked() {
                        add_clicked = true;
                    }
                    ui.add_space(12.0);
                    let mut disable_tray = self.cfg.disable_close_to_tray;
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Checkbox::new(
                                &mut disable_tray,
                                "Disable X → move to tray (show hidden icons)",
                            ),
                        )
                        .on_hover_text(
                            "Off (default): clicking X hides MountStorage to the notification area and mounts keep running. On: clicking X exits and stops managed mounts.",
                        )
                        .changed()
                    {
                        tray_setting_changed = Some(disable_tray);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let mounted = self
                            .cfg
                            .accounts
                            .iter()
                            .filter(|a| pid_for_remote(&self.mounts, &a.remote).is_some())
                            .count();
                        ui.label(
                            egui::RichText::new(format!(
                                "{} accounts · {} mounted",
                                self.cfg.accounts.len(),
                                mounted
                            ))
                            .color(UI_MUTED)
                            .size(12.0),
                        );
                    });
                });
            });

        if let Some(disable) = tray_setting_changed {
            if self.cfg.disable_close_to_tray != disable {
                self.cfg.disable_close_to_tray = disable;
                match save_config(&self.cfg) {
                    Ok(()) if disable => self.set_msg(
                        true,
                        "X now exits MountStorage and stops managed mounts.".to_string(),
                    ),
                    Ok(()) => self.set_msg(true, "X now hides MountStorage to the tray.".to_string()),
                    Err(e) => self.set_msg(false, format!("Could not save setting: {}", e)),
                }
            }
        }

        let mut row_action: Option<(usize, RowAction)> = None;
        let central_frame = egui::Frame::new()
            .fill(UI_BG)
            .inner_margin(egui::Margin::symmetric(14, 12));
        egui::CentralPanel::default()
            .frame(central_frame)
            .show(ctx, |ui| {
                if self.cfg.accounts.is_empty() {
                    ui.add_space(48.0);
                    ui.vertical_centered(|ui| {
                        egui::Frame::new()
                            .fill(UI_CARD)
                            .stroke(egui::Stroke::new(1.0, UI_BORDER))
                            .corner_radius(egui::CornerRadius::same(12))
                            .inner_margin(egui::Margin::same(24))
                            .show(ui, |ui| {
                                ui.set_width(420.0);
                                ui.vertical_centered(|ui| {
                                    ui.label(
                                        egui::RichText::new("No mounts yet")
                                            .color(UI_TEXT)
                                            .strong()
                                            .size(18.0),
                                    );
                                    ui.add_space(4.0);
                                    ui.label(
                                        egui::RichText::new(
                                            "Add a storage provider account to mount it as a Windows drive. OAuth, S3 keys, passwords, API keys and more are supported.",
                                        )
                                        .color(UI_MUTED)
                                        .size(12.5),
                                    );
                                    ui.add_space(12.0);
                                    let can_add = !busy
                                        && self.oauth.is_none()
                                        && self.add_form.is_none()
                                        && self.edit_form.is_none();
                                    if primary_button(ui, can_add, "+ Add account").clicked() {
                                        add_clicked = true;
                                    }
                                });
                            });
                    });
                    return;
                }
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let accounts = self.cfg.accounts.clone();
                        for (i, acc) in accounts.iter().enumerate() {
                            let letter = acc.drive_letter.trim().to_string();
                            let task = acc.task_name();
                            let (status, status_color) = self.gui_status(acc);
                            egui::Frame::new()
                                .fill(UI_CARD)
                                .stroke(egui::Stroke::new(1.0, UI_BORDER))
                                .corner_radius(egui::CornerRadius::same(10))
                                .inner_margin(egui::Margin::same(14))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        let (avatar_rect, _) = ui.allocate_exact_size(
                                            egui::vec2(38.0, 38.0),
                                            egui::Sense::hover(),
                                        );
                                        ui.painter().rect_filled(
                                            avatar_rect,
                                            egui::CornerRadius::same(8),
                                            tint(UI_ACCENT, UI_CARD, 0.18),
                                        );
                                        ui.painter().rect_stroke(
                                            avatar_rect,
                                            egui::CornerRadius::same(8),
                                            egui::Stroke::new(
                                                1.0,
                                                tint(UI_ACCENT, UI_CARD, 0.45),
                                            ),
                                            egui::StrokeKind::Inside,
                                        );
                                        ui.painter().text(
                                            avatar_rect.center(),
                                            egui::Align2::CENTER_CENTER,
                                            format!("{}:", letter),
                                            egui::FontId::proportional(14.0),
                                            UI_ACCENT,
                                        );
                                        ui.add_space(4.0);
                                        ui.vertical(|ui| {
                                            ui.set_max_width(
                                                (ui.available_width() - 176.0).max(160.0),
                                            );
                                            ui.horizontal_wrapped(|ui| {
                                                ui.label(
                                                    egui::RichText::new(acc.remote.as_str())
                                                        .color(UI_TEXT)
                                                        .strong()
                                                        .size(16.0),
                                                );
                                                let provider = {
                                                    let p = acc.provider_label.trim();
                                                    if p.is_empty() {
                                                        "rclone"
                                                    } else {
                                                        p
                                                    }
                                                };
                                                chip(
                                                    ui,
                                                    &format!(
                                                        "{} · {}",
                                                        provider,
                                                        auth_display(&acc.auth)
                                                    ),
                                                    UI_MUTED,
                                                    UI_CARD_HOVER,
                                                );
                                            });
                                            ui.add_space(2.0);
                                            ui.horizontal_wrapped(|ui| {
                                                chip(
                                                    ui,
                                                    &format!("{}:", letter),
                                                    UI_TEXT,
                                                    UI_CARD_HOVER,
                                                );
                                                if !acc.volume_name.trim().is_empty() {
                                                    ui.label(
                                                        egui::RichText::new(acc.volume_name.trim())
                                                            .color(UI_MUTED)
                                                            .size(12.0),
                                                    );
                                                }
                                                if !task.trim().is_empty() {
                                                    ui.label(
                                                        egui::RichText::new(format!(
                                                            "· {}",
                                                            task.trim()
                                                        ))
                                                        .color(UI_MUTED)
                                                        .size(11.5),
                                                    );
                                                }
                                            });
                                        });
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                status_pill(ui, &status, status_color);
                                            },
                                        );
                                    });
                                    ui.add_space(4.0);
                                    ui.horizontal_wrapped(|ui| {
                                        let toggle_label =
                                            if acc.enabled { "Turn off" } else { "Turn on" };
                                        let toggle_tip = if acc.enabled {
                                            "Unmount and disable this account"
                                        } else {
                                            "Enable and mount this account"
                                        };
                                        let toggle_resp = if acc.enabled {
                                            secondary_button(ui, !busy, toggle_label)
                                        } else {
                                            primary_button(ui, !busy, toggle_label)
                                        };
                                        if toggle_resp.on_hover_text(toggle_tip).clicked()
                                            && row_action.is_none()
                                        {
                                            row_action =
                                                Some((i, RowAction::Toggle(!acc.enabled)));
                                        }
                                        if secondary_button(ui, !busy, "Open")
                                            .on_hover_text(format!(
                                                "Open {}:\\ in File Explorer",
                                                letter
                                            ))
                                            .clicked()
                                            && row_action.is_none()
                                        {
                                            row_action = Some((i, RowAction::Open));
                                        }
                                        if acc.auth.eq_ignore_ascii_case("oauth")
                                            && secondary_button(ui, !busy, "Reconnect")
                                                .on_hover_text(
                                                    "Run OAuth sign-in again for this account",
                                                )
                                                .clicked()
                                            && row_action.is_none()
                                        {
                                            row_action = Some((i, RowAction::Reconnect));
                                        }
                                        if secondary_button(ui, !busy, "Edit")
                                            .on_hover_text(
                                                "Change drive letter, volume name and (for OAuth accounts) OAuth client ID / secret",
                                            )
                                            .clicked()
                                            && row_action.is_none()
                                        {
                                            row_action = Some((i, RowAction::Edit));
                                        }
                                        if danger_button(ui, !busy, "Remove")
                                            .on_hover_text(
                                                "Remove this account (the rclone remote is kept)",
                                            )
                                            .clicked()
                                            && row_action.is_none()
                                        {
                                            row_action = Some((i, RowAction::Remove));
                                        }
                                    });
                                    let mut cache_on = acc.vfs_cache;
                                    ui.add_space(2.0);
                                    if ui
                                        .add_enabled(!busy, egui::Checkbox::new(&mut cache_on, "Cache files on disk"))
                                        .on_hover_text("Buffers reads and writes locally so reopens and seeks are fast. Needs free disk space. Takes effect on the next mount.")
                                        .changed()
                                        && row_action.is_none()
                                    {
                                        row_action = Some((i, RowAction::Cache(cache_on)));
                                    }
                                });
                            ui.add_space(8.0);
                        }
                    });
            });

        if do_refresh && !busy {
            self.enqueue(Job::Refresh, "Refreshing...".to_string());
        }
        if add_clicked && !busy {
            self.open_add_form();
        }
        if let Some((idx, action)) = row_action {
            if !busy {
                self.apply_row_action(idx, action);
            }
        }

        self.show_add_window(ctx);
        self.show_edit_window(ctx);
        self.show_oauth_window(ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preset_for(backend: &str, name: &str, id: &str, secret: &str) -> OAuthPreset {
        OAuthPreset {
            name: name.to_string(),
            backend: backend.to_string(),
            client_id: id.to_string(),
            client_secret: secret.to_string(),
        }
    }

    fn preset(name: &str, id: &str, secret: &str) -> OAuthPreset {
        preset_for("drive", name, id, secret)
    }

    #[test]
    fn upsert_adds_new_preset_trimmed() {
        let mut v = Vec::new();
        upsert_preset(&mut v, " drive ", "  Home  ", "  abc.apps.googleusercontent.com ", " s3cr3t ")
            .expect("upsert");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "Home");
        assert_eq!(v[0].backend, "drive");
        assert_eq!(v[0].client_id, "abc.apps.googleusercontent.com");
        assert_eq!(v[0].client_secret, "s3cr3t");
    }

    #[test]
    fn upsert_overwrites_case_insensitive_and_updates_casing() {
        let mut v = vec![preset("Home", "old-id", "old-secret")];
        upsert_preset(&mut v, "drive", "hOmE", "new-id", "new-secret").expect("upsert");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "hOmE");
        assert_eq!(v[0].client_id, "new-id");
        assert_eq!(v[0].client_secret, "new-secret");
    }

    #[test]
    fn upsert_rejects_empty_name() {
        let mut v = Vec::new();
        let err = upsert_preset(&mut v, "drive", "   ", "id", "secret").unwrap_err();
        assert!(err.contains("required"), "unexpected error: {}", err);
        assert!(v.is_empty());
    }

    #[test]
    fn upsert_rejects_reserved_none_name() {
        let mut v = Vec::new();
        let err = upsert_preset(&mut v, "drive", "none", "id", "secret").unwrap_err();
        assert!(err.contains("reserved"), "unexpected error: {}", err);
        assert!(v.is_empty());
    }

    #[test]
    fn upsert_rejects_empty_client_id() {
        let mut v = Vec::new();
        let err = upsert_preset(&mut v, "drive", "Home", "  ", "secret").unwrap_err();
        assert!(err.contains("Client ID"), "unexpected error: {}", err);
        assert!(v.is_empty());
    }

    #[test]
    fn upsert_allows_empty_secret() {
        let mut v = Vec::new();
        upsert_preset(&mut v, "drive", "Home", "id", "").expect("upsert");
        assert_eq!(v[0].client_secret, "");
    }

    #[test]
    fn find_preset_matches_trimmed_case_insensitive() {
        let v = vec![preset("Home", "id", "secret")];
        assert!(find_preset(&v, "drive", " home ").is_some());
        assert!(find_preset(&v, " DRIVE ", "HOME").is_some());
        assert!(find_preset(&v, "drive", "WORK").is_none());
        assert!(find_preset(&v, "drive", "   ").is_none());
        assert!(find_preset(&v, "dropbox", "Home").is_none());
    }

    #[test]
    fn remove_preset_is_case_insensitive_and_reports() {
        let mut v = vec![preset("Home", "a", "b"), preset("Work", "c", "d")];
        assert!(remove_preset(&mut v, "drive", "hOmE"));
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "Work");
        assert!(!remove_preset(&mut v, "drive", "Home"));
        assert!(!remove_preset(&mut v, "drive", "  "));
    }

    #[test]
    fn remove_preset_across_backends_leaves_others() {
        let mut v = vec![
            preset("Home", "drive-id", "drive-secret"),
            preset_for("dropbox", "Home", "dropbox-id", "dropbox-secret"),
            preset_for("onedrive", "Work", "od-id", "od-secret"),
        ];
        // Delete the Dropbox preset while a Drive form is open.
        assert!(remove_preset(&mut v, "dropbox", "Home"));
        assert_eq!(v.len(), 2);
        assert_eq!(find_preset(&v, "drive", "Home").map(|p| p.client_id.as_str()), Some("drive-id"));
        assert!(find_preset(&v, "dropbox", "Home").is_none());
        assert!(remove_preset(&mut v, "onedrive", "work"));
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].backend, "drive");
        assert!(!remove_preset(&mut v, "dropbox", "Home"));
    }

    #[test]
    fn presets_are_scoped_per_backend() {
        let mut v = Vec::new();
        upsert_preset(&mut v, "drive", "Home", "drive-id", "drive-secret").expect("drive");
        upsert_preset(&mut v, "dropbox", "Home", "dropbox-id", "dropbox-secret").expect("dropbox");
        assert_eq!(v.len(), 2);
        assert_eq!(find_preset(&v, "drive", "home").map(|p| p.client_id.as_str()), Some("drive-id"));
        assert_eq!(find_preset(&v, "dropbox", "home").map(|p| p.client_id.as_str()), Some("dropbox-id"));
        assert_eq!(find_preset(&v, "onedrive", "home").map(|p| p.client_id.as_str()), None);
        // Upsert on one backend leaves the other untouched.
        upsert_preset(&mut v, "dropbox", "home", "dropbox-id2", "").expect("update");
        assert_eq!(v.len(), 2);
        assert_eq!(find_preset(&v, "drive", "home").map(|p| p.client_id.as_str()), Some("drive-id"));
        assert_eq!(find_preset(&v, "dropbox", "home").map(|p| p.client_id.as_str()), Some("dropbox-id2"));
        // Drive-only filter (Stage A Add dialog) hides other backends.
        let drive_only: Vec<&OAuthPreset> = v
            .iter()
            .filter(|p| p.backend.trim().eq_ignore_ascii_case("drive"))
            .collect();
        assert_eq!(drive_only.len(), 1);
        assert_eq!(drive_only[0].client_id, "drive-id");
        // Remove only the matching backend.
        assert!(remove_preset(&mut v, "dropbox", "HOME"));
        assert_eq!(v.len(), 1);
        assert!(find_preset(&v, "drive", "Home").is_some());
        assert!(find_preset(&v, "dropbox", "Home").is_none());
    }

    #[test]
    fn parse_presets_missing_fields_default_empty_and_drive_backend() {
        let v = parse_presets(r#"{"presets":[{"name":"Home"}]}"#);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "Home");
        assert_eq!(v[0].backend, "drive");
        assert_eq!(v[0].client_id, "");
        assert_eq!(v[0].client_secret, "");
    }

    #[test]
    fn parse_presets_keeps_explicit_backend_and_fills_blank() {
        let v = parse_presets(
            r#"{"presets":[{"name":"A","backend":"dropbox","client_id":"x"},{"name":"B","backend":"  "}]}"#,
        );
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].backend, "dropbox");
        assert_eq!(v[0].client_id, "x");
        assert_eq!(v[1].backend, "drive");
    }

    #[test]
    fn parse_presets_invalid_or_empty_json_yields_empty() {
        assert!(parse_presets("").is_empty());
        assert!(parse_presets("not json").is_empty());
        assert!(parse_presets("{}").is_empty());
        assert!(parse_presets(r#"{"presets":null}"#).is_empty());
    }

    #[test]
    fn preset_file_roundtrip_serialize_parse() {
        let original = vec![
            preset("Home", "home.apps.googleusercontent.com", "hunter2"),
            preset_for("dropbox", "Work", "work.apps.googleusercontent.com", ""),
        ];
        let file = PresetFile {
            presets: original.clone(),
        };
        let text = serde_json::to_string_pretty(&file).expect("serialize");
        let parsed = parse_presets(&text);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "Home");
        assert_eq!(parsed[0].backend, "drive");
        assert_eq!(parsed[0].client_id, "home.apps.googleusercontent.com");
        assert_eq!(parsed[0].client_secret, "hunter2");
        assert_eq!(parsed[1].name, "Work");
        assert_eq!(parsed[1].backend, "dropbox");
        assert_eq!(parsed[1].client_secret, "");
    }

    #[test]
    fn presets_path_ends_with_presets_file() {
        assert!(presets_path().ends_with(PRESETS_FILE));
        assert!(legacy_presets_path().ends_with(LEGACY_PRESETS_FILE));
        assert_ne!(PRESETS_FILE, LEGACY_PRESETS_FILE);
    }

    #[test]
    fn dpapi_secret_roundtrip_encrypts_and_decrypts() {
        let enc = encrypt_secret_field("s3cr3t").expect("encrypt");
        assert!(enc.starts_with(SECRET_PREFIX), "prefix missing");
        assert_ne!(enc, "s3cr3t");
        assert!(!enc.contains("s3cr3t"));
        assert_eq!(decrypt_secret_field(&enc).as_deref(), Some("s3cr3t"));
        assert_eq!(encrypt_secret_field("").as_deref(), Some(""));
        assert_eq!(encrypt_secret_field("   ").as_deref(), Some(""));
        assert_eq!(decrypt_secret_field("").as_deref(), Some(""));
        // Legacy plaintext values pass through unchanged.
        assert_eq!(decrypt_secret_field("plain-old").as_deref(), Some("plain-old"));
    }

    #[test]
    fn serialize_presets_encrypts_secret_and_roundtrips() {
        let original = vec![
            preset("Home", "home.apps.googleusercontent.com", "hunter2"),
            preset_for("dropbox", "Work", "work-id", ""),
        ];
        let text = serialize_presets(&original).expect("serialize");
        assert!(!text.contains("hunter2"), "plaintext secret leaked");
        assert!(text.contains(SECRET_PREFIX), "missing ciphertext prefix");
        assert!(text.contains("home.apps.googleusercontent.com"));
        let parsed = parse_presets(&text);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "Home");
        assert_eq!(parsed[0].client_id, "home.apps.googleusercontent.com");
        assert_eq!(parsed[0].client_secret, "hunter2");
        assert_eq!(parsed[1].client_secret, "");
        let report = parse_presets_report(&text);
        assert!(!report.had_plaintext);
        assert_eq!(report.decrypt_failures, 0);
    }

    #[test]
    fn parse_presets_legacy_plaintext_sets_migration_flag() {
        let legacy = r#"{"presets":[{"name":"Home","backend":"drive","client_id":"id","client_secret":"plain-secret"}]}"#;
        let report = parse_presets_report(legacy);
        assert!(report.had_plaintext);
        assert_eq!(report.decrypt_failures, 0);
        assert_eq!(report.presets[0].client_secret, "plain-secret");
        let encrypted = serialize_presets(&report.presets).expect("serialize");
        assert!(!encrypted.contains("plain-secret"));
        let report2 = parse_presets_report(&encrypted);
        assert!(!report2.had_plaintext);
        assert_eq!(report2.decrypt_failures, 0);
        assert_eq!(report2.presets[0].client_secret, "plain-secret");
    }

    #[test]
    fn parse_presets_bad_ciphertext_yields_empty_secret() {
        let good = encrypt_secret_field("good-secret").expect("encrypt");
        let text = format!(
            r#"{{"presets":[
                {{"name":"BadHex","client_id":"a","client_secret":"enc:v1:nothex"}},
                {{"name":"BadBlob","client_id":"b","client_secret":"enc:v1:deadbeef"}},
                {{"name":"Empty","client_id":"c","client_secret":"enc:v1:"}},
                {{"name":"Good","client_id":"d","client_secret":"{}"}}
            ]}}"#,
            good
        );
        let report = parse_presets_report(&text);
        assert_eq!(report.decrypt_failures, 3);
        assert_eq!(report.presets.len(), 4);
        assert_eq!(report.presets[0].client_secret, "");
        assert_eq!(report.presets[1].client_secret, "");
        assert_eq!(report.presets[2].client_secret, "");
        assert_eq!(report.presets[3].name, "Good");
        assert_eq!(report.presets[3].client_secret, "good-secret");
    }

    #[test]
    fn scrub_stale_oauth_logs_removes_only_oauth_logs() {
        let dir = std::env::temp_dir().join(format!(
            "mountstorage-scrub-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        for name in ["oauth_gdrive.log", "oauth_B.LOG", "manager.log", "notes.txt"] {
            fs::write(dir.join(name), "x").expect("write");
        }
        let removed = scrub_stale_oauth_logs(&dir);
        assert_eq!(removed, 2);
        assert!(!dir.join("oauth_gdrive.log").exists());
        assert!(!dir.join("oauth_B.LOG").exists());
        assert!(dir.join("manager.log").exists());
        assert!(dir.join("notes.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn credential_free_error_line_keeps_fatal_token_error() {
        let line = r#"Fatal error: failed to get token: oauth2: "invalid_client" "Unauthorized""#;
        let text = format!("2026/12/21 10:00:00 INFO  : preparing sign-in\n{}\n", line);
        let selected = credential_free_error_line(&text);
        assert_eq!(selected, line);
    }

    #[test]
    fn credential_free_error_line_redacts_secret_values() {
        let raw_token = "ya29.A0AfH6SMBexampleTOKENvalueWITH1234567890abcdefghijklmnopqrstuvwxyz";
        let json_line = format!(
            r#"{{"access_token":"{}","token_type":"Bearer","error":"invalid_grant"}}"#,
            raw_token
        );
        let out = credential_free_error_line(&json_line);
        assert!(!out.is_empty());
        assert!(out.contains("[redacted]"), "out: {}", out);
        assert!(!out.contains(raw_token), "raw token leaked");
        assert!(out.contains("invalid_grant"), "diagnostic lost: {}", out);

        let raw_secret = "GOCSPX-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ";
        let kv_line = format!("failed to update client_secret = {}", raw_secret);
        let out2 = credential_free_error_line(&kv_line);
        assert!(!out2.is_empty());
        assert!(out2.contains("[redacted]"), "out2: {}", out2);
        assert!(!out2.contains(raw_secret), "raw secret leaked");
    }

    #[test]
    fn credential_free_error_line_prefers_fatal_over_trailing_noise() {
        let fatal = r#"Fatal error: failed to get token: oauth2: "invalid_client" "Unauthorized""#;
        let noise = format!("access_token={}", "A".repeat(120));
        let text = format!("some info\n{}\n{}\n", fatal, noise);
        let out = credential_free_error_line(&text);
        assert_eq!(out, fatal);
        assert!(!out.contains("AAAA"), "raw token leaked");
    }

    #[test]
    fn credential_free_error_line_output_bounded_to_200_chars() {
        let long = format!("error {}", "ab ".repeat(120));
        let out = credential_free_error_line(&long);
        assert_eq!(out.chars().count(), 200);
        assert!(out.starts_with("error ab"));
    }

    #[test]
    fn read_log_tail_feeds_credential_free_error_line() {
        let dir = std::env::temp_dir().join(format!(
            "mountstorage-tail-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("oauth_test.log");
        let fatal = r#"Fatal error: failed to get token: oauth2: "invalid_client" "Unauthorized""#;
        let mut text = String::new();
        for i in 0..1500 {
            text.push_str(&format!(
                "2026/12/21 10:00:00 INFO  : waiting for browser callback {}\n",
                i
            ));
        }
        text.push_str(fatal);
        text.push('\n');
        for _ in 0..5 {
            text.push_str(&format!(
                "2026/12/21 10:00:05 DEBUG : access_token=ya29.{} refresh_token=1//{}\n",
                "A".repeat(80),
                "B".repeat(80)
            ));
        }
        fs::write(&path, &text).expect("write log");
        let tail = read_log_tail(&path, ERROR_TAIL_MAX_BYTES);
        assert!(tail.len() < text.len(), "tail should drop the head noise");
        let out = credential_free_error_line(&tail);
        assert_eq!(out, fatal);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_add_requires_drive_oauth_credentials() {
        let cfg = blank_cfg();
        let mut f = form_for_display("Google Drive", &cfg);
        let (msg, field) = expect_validation_err(validate_add(&cfg, &f));
        assert_eq!(field.as_deref(), Some("client_id"));
        assert!(msg.contains("Client ID"), "msg: {}", msg);
        f.values.insert(
            "client_id".to_string(),
            "id.apps.googleusercontent.com".to_string(),
        );
        let (msg, field) = expect_validation_err(validate_add(&cfg, &f));
        assert_eq!(field.as_deref(), Some("client_secret"));
        assert!(msg.contains("Client secret"), "msg: {}", msg);
        f.values.insert("client_secret".to_string(), "s3cr3t".to_string());
        let v = validate_add(&cfg, &f).expect("drive with own creds");
        assert_eq!(v.backend, "drive");
        let map: BTreeMap<String, String> = v.values.iter().cloned().collect();
        assert_eq!(
            map.get("client_id").map(String::as_str),
            Some("id.apps.googleusercontent.com")
        );
        assert_eq!(map.get("client_secret").map(String::as_str), Some("s3cr3t"));
    }

    #[test]
    fn legacy_config_parses_with_migration_defaults() {
        // Shape of the old gdrive_manager.json: no version, no account backend fields.
        let legacy = r#"{
            "accounts": [
                {
                    "remote": "gdrive",
                    "drive_letter": "G",
                    "volume_name": "Google Drive",
                    "enabled": true,
                    "task_name": "Rclone Google Drive Mount"
                },
                {
                    "remote": "GoogleDrivetwo",
                    "drive_letter": "A",
                    "volume_name": "Google Drive",
                    "enabled": true,
                    "task_name": ""
                }
            ],
            "rclone_path": "C:\\Users\\someone\\AppData\\Local\\Microsoft\\WinGet\\Links\\rclone.exe"
        }"#;
        let cfg: Config = serde_json::from_str(legacy).expect("legacy config parses");
        assert_eq!(cfg.version, 0);
        assert_eq!(cfg.accounts.len(), 2);
        for acc in &cfg.accounts {
            assert_eq!(acc.backend, "drive");
            assert_eq!(acc.provider_label, "Google Drive");
            assert_eq!(acc.auth, "oauth");
            assert!(!acc.vfs_cache);
        }
        assert_eq!(cfg.accounts[0].task_name, "Rclone Google Drive Mount");
        assert_eq!(cfg.accounts[1].task_name(), "Rclone Mount GoogleDrivetwo");
        assert!(cfg.rclone_path.is_some());
        assert!(!cfg.disable_close_to_tray);

        // Saving stamps version 2 and keeps the new account fields.
        let mut migrated = cfg.clone();
        migrated.version = CONFIG_VERSION;
        let text = serde_json::to_string_pretty(&migrated).expect("serialize");
        let back: Config = serde_json::from_str(&text).expect("reparse");
        assert_eq!(back.version, 2);
        assert_eq!(back.accounts[0].backend, "drive");
        assert_eq!(back.accounts[0].provider_label, "Google Drive");
        assert_eq!(back.accounts[0].auth, "oauth");
        assert!(!back.accounts[0].vfs_cache);
        assert!(!back.disable_close_to_tray);
    }

    #[test]
    fn config_disable_close_to_tray_defaults_false_and_round_trips() {
        assert!(!Config::default().disable_close_to_tray);
        assert!(!seed_config().disable_close_to_tray);
        assert!(!blank_cfg().disable_close_to_tray);

        let minimal = r#"{"version":2,"accounts":[],"rclone_path":null}"#;
        let parsed: Config = serde_json::from_str(minimal).expect("minimal config parses");
        assert!(!parsed.disable_close_to_tray);

        let mut cfg = blank_cfg();
        cfg.disable_close_to_tray = true;
        let text = serde_json::to_string_pretty(&cfg).expect("serialize");
        assert!(text.contains("\"disable_close_to_tray\": true"));
        let back: Config = serde_json::from_str(&text).expect("reparse");
        assert!(back.disable_close_to_tray);
    }

    #[test]
    fn should_hide_to_tray_truth_table() {
        assert!(should_hide_to_tray(true, false));
        assert!(!should_hide_to_tray(true, true));
        assert!(!should_hide_to_tray(false, false));
        assert!(!should_hide_to_tray(false, true));
    }

    #[test]
    fn seed_config_is_drive_account_with_version() {
        let cfg = seed_config();
        assert_eq!(cfg.version, CONFIG_VERSION);
        assert_eq!(cfg.accounts.len(), 1);
        let acc = &cfg.accounts[0];
        assert_eq!(acc.backend, "drive");
        assert_eq!(acc.provider_label, "Google Drive");
        assert_eq!(acc.auth, "oauth");
        assert_eq!(acc.remote, "gdrive");
        assert_eq!(acc.task_name(), "Rclone Google Drive Mount");
    }

    #[test]
    fn account_new_drive_sets_backend_fields() {
        let acc = Account::new_drive(
            "gdrive".to_string(),
            "G".to_string(),
            "Google Drive".to_string(),
            false,
            String::new(),
        );
        assert_eq!(acc.backend, "drive");
        assert_eq!(acc.provider_label, "Google Drive");
        assert_eq!(acc.auth, "oauth");
        assert_eq!(acc.task_name(), "Rclone Mount gdrive");
    }

    #[test]
    fn task_xml_stamps_v4_marker_exe_and_rclone() {
        let acc = Account::new_drive(
            "gdrive".to_string(),
            "G".to_string(),
            "Google Drive".to_string(),
            true,
            "Rclone Google Drive Mount".to_string(),
        );
        let exe = "C:\\Tools\\MountStorage.exe";
        let rclone = "C:\\Tools\\bin\\rclone.exe";
        let xml = task_xml(&acc, rclone, exe);
        assert!(xml.contains("[mountstorage-helper-v4]"));
        assert!(xml.contains(HELPER_MARKER));
        assert!(!xml.contains(LEGACY_HELPER_MARKER));
        assert!(!xml.contains("--network-mode"));
        assert!(xml.contains("--mount-helper &quot;C:\\Tools\\bin\\rclone.exe&quot; mount gdrive: G:"));
        assert!(xml.contains("--volname &quot;Google Drive&quot;"));
        assert!(xml.contains("<Command>C:\\Tools\\MountStorage.exe</Command>"));
        assert!(task_xml_is_helper(&xml, exe, rclone));
    }

    #[test]
    fn task_xml_cache_on_uses_vfs_cache_full() {
        let mut acc = Account::new_drive(
            "gdrive".to_string(),
            "G".to_string(),
            "Google Drive".to_string(),
            true,
            "Rclone Google Drive Mount".to_string(),
        );
        let exe = "C:\\Tools\\MountStorage.exe";
        let rclone = "C:\\Tools\\bin\\rclone.exe";
        let off_xml = task_xml(&acc, rclone, exe);
        assert!(off_xml.contains("--vfs-cache-mode off --links"));
        acc.vfs_cache = true;
        let xml = task_xml(&acc, rclone, exe);
        assert!(xml.contains("--vfs-cache-mode full --links"));
        assert!(!xml.contains("--vfs-cache-mode off"));
        assert_eq!(task_xml_cache_mode(&xml).as_deref(), Some("full"));
        assert!(task_xml_is_helper(&xml, exe, rclone));
    }

    #[test]
    fn task_xml_cache_mode_round_trips_and_rejects_garbage() {
        assert_eq!(
            task_xml_cache_mode("--vfs-cache-mode off --links").as_deref(),
            Some("off")
        );
        assert_eq!(
            task_xml_cache_mode("--vfs-cache-mode full --links").as_deref(),
            Some("full")
        );
        assert_eq!(
            task_xml_cache_mode("<Arguments>--vfs-cache-mode FULL --links</Arguments>").as_deref(),
            Some("full")
        );
        assert_eq!(task_xml_cache_mode("--vfs-cache-mode"), None);
        assert_eq!(task_xml_cache_mode("--vfs-cache-mode \"off\""), None);
        assert_eq!(task_xml_cache_mode("--vfs-cache-mode <off>"), None);
        assert_eq!(task_xml_cache_mode("mount gdrive: G: --links"), None);
        assert_eq!(task_xml_cache_mode(""), None);
    }

    #[test]
    fn task_xml_cache_mode_mismatch_is_not_current() {
        let cache_acc = {
            let mut acc = Account::new_drive(
                "gdrive".to_string(),
                "G".to_string(),
                "Google Drive".to_string(),
                true,
                "Rclone Google Drive Mount".to_string(),
            );
            acc.vfs_cache = true;
            acc
        };
        let off_acc = Account::new_drive(
            "gdrive".to_string(),
            "G".to_string(),
            "Google Drive".to_string(),
            true,
            "Rclone Google Drive Mount".to_string(),
        );
        let exe = "C:\\Tools\\MountStorage.exe";
        let rclone = "C:\\Tools\\bin\\rclone.exe";
        let full_xml = task_xml(&cache_acc, rclone, exe);
        let off_xml = task_xml(&off_acc, rclone, exe);
        assert!(task_xml_matches(&full_xml, &cache_acc, exe, rclone));
        assert!(task_xml_matches(&off_xml, &off_acc, exe, rclone));
        // A task generated with cache on must be rewritten when the account has cache off,
        // and vice versa, even though the helper format itself is still valid.
        assert!(task_xml_is_helper(&full_xml, exe, rclone));
        assert!(task_xml_is_helper(&off_xml, exe, rclone));
        assert!(!task_xml_matches(&full_xml, &off_acc, exe, rclone));
        assert!(!task_xml_matches(&off_xml, &cache_acc, exe, rclone));
    }

    #[test]
    fn task_xml_helper_check_accepts_v4_and_rejects_legacy_or_wrong_paths() {
        let acc = Account::new_drive(
            "gdrive".to_string(),
            "G".to_string(),
            "Google Drive".to_string(),
            true,
            "Rclone Google Drive Mount".to_string(),
        );
        let exe = "C:\\Tools\\MountStorage.exe";
        let rclone = "C:\\Tools\\bin\\rclone.exe";
        let xml = task_xml(&acc, rclone, exe);
        assert!(task_xml_is_helper(&xml, exe, rclone));
        assert!(task_xml_is_helper(&xml, &exe.to_ascii_uppercase(), rclone));

        // Wrong rclone path (e.g. WinGet vanilla rclone) must not validate.
        let other_rclone = "C:\\Users\\x\\AppData\\Local\\Microsoft\\WinGet\\Links\\rclone.exe";
        assert!(!task_xml_is_helper(&xml, exe, other_rclone));
        // Wrong exe path must not validate.
        assert!(!task_xml_is_helper(&xml, "C:\\Old\\gdrive_manager.exe", rclone));
        // v3 helper tasks used --network-mode and must be migrated.
        let v3_xml = xml
            .replace(HELPER_MARKER, "[mountstorage-helper-v3]")
            .replace(
                "--vfs-cache-mode off --links",
                "--vfs-cache-mode off --network-mode --links",
            );
        assert!(v3_xml.contains("--network-mode"));
        assert!(!v3_xml.contains(HELPER_MARKER));
        assert!(!task_xml_is_helper(&v3_xml, exe, rclone));
        // Legacy v2 helper task must be migrated.
        let legacy_xml = xml
            .replace(HELPER_MARKER, LEGACY_HELPER_MARKER)
            .replace("MountStorage.exe", "gdrive_manager.exe");
        assert!(!task_xml_is_helper(&legacy_xml, exe, rclone));
        assert!(!task_xml_is_helper(&legacy_xml, "C:\\Old\\gdrive_manager.exe", rclone));
        // Direct rclone task (no helper) must be migrated.
        let direct = format!(
            "<Task><Actions><Exec><Command>{}</Command><Arguments>mount gdrive: G:</Arguments></Exec></Actions></Task>",
            rclone
        );
        assert!(!task_xml_is_helper(&direct, exe, rclone));
    }

    #[test]
    fn task_xml_letter_and_volume_round_trip_matches() {
        let acc = Account::new_drive(
            "gdrive".to_string(),
            "G".to_string(),
            "Google Drive".to_string(),
            true,
            "Rclone Google Drive Mount".to_string(),
        );
        let exe = "C:\\Tools\\MountStorage.exe";
        let rclone = "C:\\Tools\\bin\\rclone.exe";
        let xml = task_xml(&acc, rclone, exe);
        assert!(task_xml_matches(&xml, &acc, exe, rclone));
        assert_eq!(task_xml_drive_letter(&xml, "gdrive").as_deref(), Some("G"));
        assert_eq!(task_xml_drive_letter(&xml, "GDRIVE").as_deref(), Some("G"));
        assert_eq!(task_xml_volume(&xml).as_deref(), Some("Google Drive"));
        assert!(!acc.vfs_cache);
        let mut cached = acc.clone();
        cached.vfs_cache = true;
        let cached_xml = task_xml(&cached, rclone, exe);
        assert!(task_xml_matches(&cached_xml, &cached, exe, rclone));
        assert!(!task_xml_matches(&xml, &cached, exe, rclone));
        assert!(!task_xml_matches(&cached_xml, &acc, exe, rclone));
    }

    #[test]
    fn task_xml_drive_letter_mismatch_is_not_current() {
        let acc = Account::new_drive(
            "gdrive".to_string(),
            "G".to_string(),
            "Google Drive".to_string(),
            true,
            "Rclone Google Drive Mount".to_string(),
        );
        let mut moved = acc.clone();
        moved.drive_letter = "H".to_string();
        let exe = "C:\\Tools\\MountStorage.exe";
        let rclone = "C:\\Tools\\bin\\rclone.exe";
        let old_xml = task_xml(&acc, rclone, exe);
        assert!(task_xml_matches(&old_xml, &acc, exe, rclone));
        assert!(!task_xml_matches(&old_xml, &moved, exe, rclone));
        let new_xml = task_xml(&moved, rclone, exe);
        assert!(task_xml_matches(&new_xml, &moved, exe, rclone));
        assert!(!task_xml_matches(&new_xml, &acc, exe, rclone));
        // The stored letter is compared trimmed and case-insensitively.
        let mut lower = acc.clone();
        lower.drive_letter = " g ".to_string();
        assert!(task_xml_matches(&old_xml, &lower, exe, rclone));
    }

    #[test]
    fn task_xml_volume_mismatch_is_not_current() {
        let acc = Account::new_drive(
            "gdrive".to_string(),
            "G".to_string(),
            "Google Drive".to_string(),
            true,
            "Rclone Google Drive Mount".to_string(),
        );
        let mut renamed = acc.clone();
        renamed.volume_name = "Archive".to_string();
        let exe = "C:\\Tools\\MountStorage.exe";
        let rclone = "C:\\Tools\\bin\\rclone.exe";
        let old_xml = task_xml(&acc, rclone, exe);
        assert!(task_xml_matches(&old_xml, &acc, exe, rclone));
        assert!(!task_xml_matches(&old_xml, &renamed, exe, rclone));
    }

    #[test]
    fn task_xml_volume_default_and_entity_volume_round_trip() {
        let mut acc = Account::new_drive(
            "gdrive".to_string(),
            "G".to_string(),
            String::new(),
            true,
            String::new(),
        );
        let exe = "C:\\Tools\\MountStorage.exe";
        let rclone = "C:\\Tools\\bin\\rclone.exe";
        let xml = task_xml(&acc, rclone, exe);
        assert!(xml.contains("--volname &quot;Google Drive&quot;"));
        assert_eq!(task_xml_volume(&xml).as_deref(), Some("Google Drive"));
        assert!(task_xml_matches(&xml, &acc, exe, rclone));

        acc.volume_name = "R&D \"Archive\"".to_string();
        let xml = task_xml(&acc, rclone, exe);
        assert_eq!(task_xml_volume(&xml).as_deref(), Some("R&D 'Archive'"));
        assert!(task_xml_matches(&xml, &acc, exe, rclone));

        assert_eq!(
            xml_unescape(&xml_escape("R&D \"Archive\" <x> 'y'")),
            "R&D \"Archive\" <x> 'y'"
        );
        assert_eq!(xml_unescape("&amp;lt;"), "&lt;");
        assert_eq!(xml_unescape("a & b"), "a & b");
        assert_eq!(task_xml_drive_letter(&xml, "other"), None);
        assert_eq!(task_xml_volume("mount gdrive: G: --links"), None);
    }

    fn edit_cfg_two_accounts() -> Config {
        let mut cfg = blank_cfg();
        cfg.accounts.push(Account::new_drive(
            "gdrive".to_string(),
            "G".to_string(),
            "Google Drive".to_string(),
            true,
            "Rclone Google Drive Mount".to_string(),
        ));
        cfg.accounts.push(Account::new_drive(
            "other".to_string(),
            "H".to_string(),
            "Other".to_string(),
            true,
            String::new(),
        ));
        cfg
    }

    #[test]
    fn validate_edit_rejects_bad_letters() {
        let cfg = edit_cfg_two_accounts();
        for bad in ["", "GG", "1", "  ", "G1"] {
            let (msg, field) = validate_edit_with_mask(&cfg, 0, bad, "Google Drive", 0)
                .expect_err("bad letter must be rejected");
            assert!(msg.contains("single letter A-Z"), "msg: {}", msg);
            assert_eq!(field.as_deref(), Some("letter"));
        }
        let (letter, volume) = validate_edit_with_mask(&cfg, 0, " g ", "Google Drive", 0)
            .expect("lowercase g is accepted");
        assert_eq!(letter, "G");
        assert_eq!(volume, "Google Drive");
        let (letter, _) = validate_edit(&cfg, 0, " g ", "Google Drive").expect("trimmed g accepted");
        assert_eq!(letter, "G");
        let (msg, field) = validate_edit_with_mask(&cfg, 9, "G", "", 0)
            .expect_err("out of range index must be rejected");
        assert_eq!(msg, "Account no longer exists.");
        assert!(field.is_none());
    }

    #[test]
    fn validate_edit_exempts_own_letter_and_rejects_other_mask_bits() {
        let cfg = edit_cfg_two_accounts();
        let mask_g = 1u32 << (b'G' - b'A');
        // Own letter stays allowed even when its bit is set in the mask.
        assert!(validate_edit_with_mask(&cfg, 0, "G", "Google Drive", mask_g).is_ok());
        assert!(validate_edit_with_mask(&cfg, 0, "g", "Google Drive", mask_g).is_ok());
        // A different letter whose bit is set must be rejected.
        let mask_gk = mask_g | (1u32 << (b'K' - b'A'));
        let (msg, field) = validate_edit_with_mask(&cfg, 0, "K", "Google Drive", mask_gk)
            .expect_err("masked letter must be rejected");
        assert!(msg.contains("already in use by Windows"), "msg: {}", msg);
        assert_eq!(field.as_deref(), Some("letter"));
        // A free letter (bit clear, not used by another account) is accepted.
        let (letter, _) = validate_edit_with_mask(&cfg, 0, "k", "Google Drive", mask_g)
            .expect("free letter accepted");
        assert_eq!(letter, "K");
    }

    #[test]
    fn validate_edit_rejects_duplicate_letter_of_other_account() {
        let cfg = edit_cfg_two_accounts();
        let (msg, field) = validate_edit_with_mask(&cfg, 0, "h", "", 0)
            .expect_err("letter used by another account must be rejected");
        assert_eq!(msg, "Drive letter H: is already used by another account.");
        assert_eq!(field.as_deref(), Some("letter"));
        // Own letter is allowed (duplicate check skips the edited account).
        assert!(validate_edit_with_mask(&cfg, 0, "G", "", 0).is_ok());
        // Editing the account that owns H to H is allowed too.
        assert!(validate_edit_with_mask(&cfg, 1, "H", "", 0).is_ok());
    }

    #[test]
    fn validate_edit_defaults_empty_volume_to_provider_label() {
        let mut cfg = edit_cfg_two_accounts();
        cfg.accounts[0].volume_name = "Old".to_string();
        cfg.accounts[0].provider_label = "Google Drive".to_string();
        let (letter, volume) = validate_edit_with_mask(&cfg, 0, "G", "   ", 0)
            .expect("empty volume defaults to provider label");
        assert_eq!(letter, "G");
        assert_eq!(volume, "Google Drive");
        let (_, volume) = validate_edit_with_mask(&cfg, 0, "G", " My Drive ", 0)
            .expect("typed volume is trimmed");
        assert_eq!(volume, "My Drive");
        cfg.accounts[0].provider_label = "   ".to_string();
        let (_, volume) = validate_edit_with_mask(&cfg, 0, "G", "", 0)
            .expect("blank provider label falls back");
        assert_eq!(volume, "Google Drive");
    }

    #[test]
    fn drive_helpers_parse_letters_and_roots() {
        assert_eq!(drive_letter_index("g"), Some(6));
        assert_eq!(drive_letter_index("G:"), Some(6));
        assert_eq!(drive_letter_index("G:\\"), Some(6));
        assert_eq!(drive_letter_index(" g: "), Some(6));
        assert_eq!(drive_letter_index(""), None);
        assert_eq!(drive_letter_index(":"), None);
        assert_eq!(drive_letter_index("GG"), None);
        assert_eq!(drive_letter_index("7"), None);
        assert_eq!(drive_letter_index("G:x"), None);
        assert_eq!(drive_root_wide("g"), Some(wide("G:\\")));
        assert_eq!(drive_root_wide("G:"), Some(wide("G:\\")));
        assert_eq!(drive_root_wide(""), None);
        assert_eq!(drive_root_wide("1"), None);
    }

    fn blank_cfg() -> Config {
        Config {
            version: CONFIG_VERSION,
            accounts: Vec::new(),
            rclone_path: None,
            disable_close_to_tray: false,
        }
    }

    fn expect_validation_err(
        res: Result<ValidAdd, (String, Option<String>)>,
    ) -> (String, Option<String>) {
        match res {
            Err(e) => e,
            Ok(_) => panic!("expected validation error"),
        }
    }

    fn free_letter_for(cfg: &Config) -> String {
        let mask = logical_drives_mask();
        for c in b'A'..=b'Z' {
            let l = (c as char).to_string();
            let used_by_cfg = cfg
                .accounts
                .iter()
                .any(|a| a.drive_letter.trim().eq_ignore_ascii_case(&l));
            if mask & (1u32 << (c - b'A')) == 0 && !used_by_cfg {
                return l;
            }
        }
        panic!("no free drive letter for test");
    }

    fn form_for_display(display: &str, cfg: &Config) -> AddForm {
        let catalog = providers::catalog_entries();
        let idx = catalog
            .iter()
            .position(|e| e.display == display)
            .unwrap_or_else(|| panic!("catalog display '{}'", display));
        let e = catalog[idx];
        AddForm {
            step: AddStep::Configure,
            search: String::new(),
            category: "All".to_string(),
            catalog_idx: Some(idx),
            remote: "testremote".to_string(),
            letter: free_letter_for(cfg),
            volume: e.display.to_string(),
            remote_edited: true,
            values: e
                .presets
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            preset_name: String::new(),
            error: String::new(),
            invalid_field: None,
        }
    }

    #[test]
    fn build_create_args_oauth_excludes_auth_and_config_keys_deterministically() {
        let vals: Vec<(String, String)> = [
            ("token", "tok"),
            ("auth_url", "https://auth.example/"),
            ("token_url", "https://token.example/"),
            ("client_credentials", "true"),
            ("config_is_local", "false"),
            ("config_refresh_token", "x"),
            ("scope", "drive"),
            ("client_secret", "sec1"),
            ("client_id", "id1"),
            ("root_folder_id", "   "),
            ("", "ignored"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let args = build_create_args("gd", "drive", &vals, true);
        let got: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_eq!(
            got,
            vec![
                "config",
                "create",
                "gd",
                "drive",
                "client_id",
                "id1",
                "client_secret",
                "sec1",
                "scope",
                "drive",
            ]
        );
        for banned in ["token", "auth_url", "token_url", "client_credentials", "config_is_local"] {
            assert!(!got.contains(&banned), "oauth args leaked key {}", banned);
        }
    }

    #[test]
    fn build_create_args_nonoauth_keeps_nonempty_values_sorted() {
        let vals: Vec<(String, String)> = [
            ("url", " https://example.com/dav/ "),
            ("user", "alice"),
            ("pass", "pw"),
            ("vendor", "   "),
            ("bearer_token", "tok"),
            ("token", "keep"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        let args = build_create_args("dav", "webdav", &vals, false);
        let got: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_eq!(
            got,
            vec![
                "config",
                "create",
                "dav",
                "webdav",
                "bearer_token",
                "tok",
                "pass",
                "pw",
                "token",
                "keep",
                "url",
                "https://example.com/dav/",
                "user",
                "alice",
            ]
        );
    }

    #[test]
    fn validate_add_enforces_required_dynamic_fields() {
        let cfg = blank_cfg();

        let mut f = form_for_display("Terabox", &cfg);
        let (msg, field) = expect_validation_err(validate_add(&cfg, &f));
        assert!(msg.starts_with("Required:"), "terabox msg: {}", msg);
        assert_eq!(field.as_deref(), Some("cookie"));
        f.values.insert("cookie".to_string(), "browser-cookie".to_string());
        let v = validate_add(&cfg, &f).expect("terabox with cookie");
        assert_eq!(v.backend, "terabox");
        assert_eq!(v.auth, "apikey");
        assert_eq!(v.provider_label, "Terabox");

        let mut f = form_for_display("Alist", &cfg);
        let (msg, field) = expect_validation_err(validate_add(&cfg, &f));
        assert!(msg.starts_with("Required:"), "alist msg: {}", msg);
        assert_eq!(field.as_deref(), Some("url"));
        f.values.insert("url".to_string(), "https://alist.example/".to_string());
        assert!(validate_add(&cfg, &f).is_ok());

        let mut f = form_for_display("WebDAV", &cfg);
        let (msg, field) = expect_validation_err(validate_add(&cfg, &f));
        assert!(msg.starts_with("Required:"), "webdav msg: {}", msg);
        assert_eq!(field.as_deref(), Some("url"));
        f.values.insert("url".to_string(), "https://dav.example/".to_string());
        f.values.insert("vendor".to_string(), String::new());
        assert!(validate_add(&cfg, &f).is_ok());
    }

    #[test]
    fn validate_add_s3_requires_provider_and_endpoint_for_other() {
        let cfg = blank_cfg();
        let mut f = form_for_display("Amazon S3 (compatible)", &cfg);
        let (msg, field) = expect_validation_err(validate_add(&cfg, &f));
        assert!(msg.starts_with("Required:"), "s3 msg: {}", msg);
        assert_eq!(field.as_deref(), Some("provider"));
        f.values.insert("provider".to_string(), "Other".to_string());
        let (msg, field) = expect_validation_err(validate_add(&cfg, &f));
        assert!(msg.starts_with("Required:"), "s3 other msg: {}", msg);
        assert_eq!(field.as_deref(), Some("endpoint"));
        f.values.insert("provider".to_string(), "AWS".to_string());
        f.values.insert("access_key_id".to_string(), "AKIA".to_string());
        let v = validate_add(&cfg, &f).expect("generic s3 with provider");
        assert_eq!(v.backend, "s3");
        let map: BTreeMap<String, String> = v.values.iter().cloned().collect();
        assert_eq!(map.get("provider").map(String::as_str), Some("AWS"));
        assert_eq!(map.get("access_key_id").map(String::as_str), Some("AKIA"));

        // Brand preset satisfies provider; exported values include the preset.
        let f = form_for_display("Amazon S3", &cfg);
        let v = validate_add(&cfg, &f).expect("brand s3");
        let map: BTreeMap<String, String> = v.values.iter().cloned().collect();
        assert_eq!(map.get("provider").map(String::as_str), Some("AWS"));
    }

    #[test]
    fn validate_add_local_ok_and_remote_letter_rules_preserved() {
        let mut cfg = blank_cfg();
        let f = form_for_display("The local filesystem", &cfg);
        let v = validate_add(&cfg, &f).expect("local provider valid");
        assert_eq!(v.backend, "local");
        assert_eq!(v.auth, "special");
        assert_eq!(v.remote, "testremote");
        assert_eq!(v.provider_label, "The local filesystem");
        assert_eq!(v.volume, "The local filesystem");
        assert_eq!(v.form_idx, f.catalog_idx);
        assert_eq!(account_from_valid(&v).enabled, false);

        let mut bad = form_for_display("The local filesystem", &cfg);
        bad.remote = "bad name".to_string();
        assert_eq!(expect_validation_err(validate_add(&cfg, &bad)).1.as_deref(), Some("remote"));
        bad.remote = "testremote".to_string();
        bad.letter = "GG".to_string();
        assert_eq!(expect_validation_err(validate_add(&cfg, &bad)).1.as_deref(), Some("letter"));

        // Existing managed remote/letter conflict.
        cfg.accounts.push(account_from_valid(&v));
        let mut dup = form_for_display("The local filesystem", &cfg);
        dup.remote = "testremote".to_string();
        dup.letter = free_letter_for(&cfg);
        assert_eq!(expect_validation_err(validate_add(&cfg, &dup)).1.as_deref(), Some("remote"));
        dup.remote = "otherremote".to_string();
        dup.letter = v.letter.clone();
        assert_eq!(expect_validation_err(validate_add(&cfg, &dup)).1.as_deref(), Some("letter"));
    }

    #[test]
    fn dump_remote_type_requires_exact_remote_name() {
        let dump = r#"{"GoogleDrive":{"type":"drive","scope":"drive"},"dav":{"type":"webdav"}}"#;
        assert_eq!(
            dump_remote_type(dump, "GoogleDrive").unwrap().as_deref(),
            Some("drive")
        );
        // rclone config sections are case-sensitive: a typed name that differs
        // in case must not match an existing section.
        assert_eq!(dump_remote_type(dump, "googledrive").unwrap(), None);
        assert_eq!(dump_remote_type(dump, "GDRIVE").unwrap(), None);
        assert_eq!(
            dump_remote_type(dump, " dav ").unwrap().as_deref(),
            Some("webdav")
        );
        assert_eq!(dump_remote_type(dump, "Dav").unwrap(), None);
        assert_eq!(dump_remote_type(dump, "missing").unwrap(), None);
        assert!(dump_remote_type("not json", "x").is_err());
    }

    #[test]
    fn dump_remote_client_id_parses_exact_remote_and_hides_secret() {
        let dump = r#"{
            "GoogleDrive": {"type":"drive","client_id":"upper-id.apps.googleusercontent.com","client_secret":"upper-secret"},
            "googledrive": {"type":"drive","client_id":"  lower-id  ","client_secret":"lower-secret"},
            "nosecret": {"type":"drive","client_id":"id-only"},
            "empty": {"type":"drive","client_id":"   ","client_secret":"   "}
        }"#;
        let (id, has_secret) = dump_remote_client_id(dump, "googledrive")
            .unwrap()
            .expect("exact lowercase remote");
        assert_eq!(id.as_deref(), Some("lower-id"));
        assert!(has_secret);
        let (id, has_secret) = dump_remote_client_id(dump, "GoogleDrive")
            .unwrap()
            .expect("exact uppercase remote");
        assert_eq!(id.as_deref(), Some("upper-id.apps.googleusercontent.com"));
        assert!(has_secret);
        // Case mismatch does not match a section.
        assert_eq!(dump_remote_client_id(dump, "GOOGLEDRIVE").unwrap(), None);
        let (id, has_secret) = dump_remote_client_id(dump, "nosecret").unwrap().unwrap();
        assert_eq!(id.as_deref(), Some("id-only"));
        assert!(!has_secret);
        let (id, has_secret) = dump_remote_client_id(dump, "empty").unwrap().unwrap();
        assert_eq!(id, None);
        assert!(!has_secret);
        assert_eq!(dump_remote_client_id(dump, "missing").unwrap(), None);
        assert!(dump_remote_client_id("not json", "x").is_err());
        // The secret value never appears in the parsed result.
        let parsed = format!(
            "{:?} {:?}",
            dump_remote_client_id(dump, "googledrive").unwrap(),
            dump_remote_client_id(dump, "GoogleDrive").unwrap()
        );
        assert!(!parsed.contains("lower-secret"));
        assert!(!parsed.contains("upper-secret"));
    }

    #[test]
    fn build_update_client_args_deterministic_and_trimmed() {
        let both = build_update_client_args("gdrive", Some("  id1  "), Some(" sec1 ")).unwrap();
        let got: Vec<&str> = both.iter().map(String::as_str).collect();
        assert_eq!(
            got,
            vec![
                "config",
                "update",
                "gdrive",
                "client_id",
                "id1",
                "client_secret",
                "sec1",
                "config_refresh_token",
                "false",
                "--non-interactive",
                "--ask-password=false",
            ]
        );

        let id_only = build_update_client_args("gdrive", Some("id1"), None).unwrap();
        let got: Vec<&str> = id_only.iter().map(String::as_str).collect();
        assert_eq!(
            got,
            vec![
                "config",
                "update",
                "gdrive",
                "client_id",
                "id1",
                "config_refresh_token",
                "false",
                "--non-interactive",
                "--ask-password=false",
            ]
        );

        let secret_only = build_update_client_args("gdrive", None, Some("sec1")).unwrap();
        let got: Vec<&str> = secret_only.iter().map(String::as_str).collect();
        assert_eq!(
            got,
            vec![
                "config",
                "update",
                "gdrive",
                "client_secret",
                "sec1",
                "config_refresh_token",
                "false",
                "--non-interactive",
                "--ask-password=false",
            ]
        );

        assert_eq!(build_update_client_args("gdrive", None, None), None);
        assert_eq!(
            build_update_client_args("gdrive", Some("   "), Some("  ")),
            None
        );

        // Blank id is omitted even when a real secret is present.
        let mixed = build_update_client_args("gdrive", Some("  "), Some("sec1")).unwrap();
        assert!(!mixed.iter().any(|a| a == "client_id"));
        assert!(mixed.iter().any(|a| a == "client_secret"));
    }

    #[test]
    fn resolve_client_edit_rules() {
        // New Client ID without a secret is rejected on the secret field.
        let (msg, field) = resolve_client_edit(Some("old-id"), "new-id", "").unwrap_err();
        assert!(msg.contains("Client secret"), "msg: {}", msg);
        assert_eq!(field.as_deref(), Some("client_secret"));

        // Unchanged ID with a new secret updates only the secret.
        let edit = resolve_client_edit(Some("same-id"), "same-id", " new-secret ").unwrap();
        assert_eq!(edit.client_id, None);
        assert_eq!(edit.client_secret.as_deref(), Some("new-secret"));

        // Blank ID + blank secret is a no-op.
        let edit = resolve_client_edit(Some("same-id"), "  ", "  ").unwrap();
        assert_eq!(
            edit,
            ClientEdit {
                client_id: None,
                client_secret: None
            }
        );

        // ID equal to the stored one + blank secret is a no-op.
        let edit = resolve_client_edit(Some("same-id"), "same-id", "").unwrap();
        assert_eq!(
            edit,
            ClientEdit {
                client_id: None,
                client_secret: None
            }
        );

        // New ID with matching secret sends both (trimmed).
        let edit = resolve_client_edit(Some("old-id"), " new-id ", " new-secret ").unwrap();
        assert_eq!(edit.client_id.as_deref(), Some("new-id"));
        assert_eq!(edit.client_secret.as_deref(), Some("new-secret"));

        // No stored ID yet: any non-empty ID counts as a change.
        let edit = resolve_client_edit(None, "first-id", "first-secret").unwrap();
        assert_eq!(edit.client_id.as_deref(), Some("first-id"));
        assert_eq!(edit.client_secret.as_deref(), Some("first-secret"));
        let (_, field) = resolve_client_edit(None, "first-id", "").unwrap_err();
        assert_eq!(field.as_deref(), Some("client_secret"));

        // Control characters are rejected on the offending field.
        let (msg, field) = resolve_client_edit(None, "bad\nid", "sec").unwrap_err();
        assert_eq!(msg, "Client ID may not contain control characters.");
        assert_eq!(field.as_deref(), Some("client_id"));
        let (msg, field) = resolve_client_edit(None, "good-id", "bad\tsecret").unwrap_err();
        assert_eq!(msg, "Client secret may not contain control characters.");
        assert_eq!(field.as_deref(), Some("client_secret"));
    }

    #[test]
    fn oauth_creds_from_values_extracts_only_nonempty() {
        let vals: Vec<(String, String)> = [
            ("client_id", "  id1  "),
            ("client_secret", " sec1 "),
            ("scope", "drive"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        assert_eq!(
            oauth_creds_from_values(&vals),
            (Some("id1".to_string()), Some("sec1".to_string()))
        );
        let vals: Vec<(String, String)> = [("client_id", "   "), ("client_secret", "")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(oauth_creds_from_values(&vals), (None, None));
        let vals = vec![("client_secret".to_string(), "only-secret".to_string())];
        assert_eq!(
            oauth_creds_from_values(&vals),
            (None, Some("only-secret".to_string()))
        );
    }

    #[test]
    fn looks_like_question_json_detects_interactive_prompt() {
        assert!(looks_like_question_json(
            r#"[{"Name":"client_id","State":"","Option":{}}]"#
        ));
        assert!(looks_like_question_json(
            r#"{"State":"","Option":{},"Help":"..."}"#
        ));
        assert!(!looks_like_question_json(""));
        assert!(!looks_like_question_json(r#"{"client_id":"id1"}"#));
        assert!(!looks_like_question_json(r#"{"State":"x"}"#));
    }

    #[test]
    fn unique_remote_name_suffixes_on_collision() {
        let mut cfg = blank_cfg();
        assert_eq!(unique_remote_name(&cfg, "googledrive"), "googledrive");
        cfg.accounts.push(Account::new_drive(
            "GoogleDrive".to_string(),
            "G".to_string(),
            "Google Drive".to_string(),
            false,
            String::new(),
        ));
        assert_eq!(unique_remote_name(&cfg, "googledrive"), "googledrive2");
        cfg.accounts.push(Account::new_drive(
            "googledrive2".to_string(),
            "H".to_string(),
            "Google Drive".to_string(),
            false,
            String::new(),
        ));
        assert_eq!(unique_remote_name(&cfg, "googledrive"), "googledrive3");
    }
}

