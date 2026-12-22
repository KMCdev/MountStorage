<div align="center">

<img src="assets/icon.png" width="96" alt="MountStorage icon">

<h1>MountStorage</h1>

**Every rclone cloud, mounted as a Windows drive — in one clean tray app.**

[![Version v0.4.0](https://img.shields.io/badge/version-v0.4.0-blue.svg)](https://github.com/KMCdev/MountStorage/releases/tag/v0.4.0)
![Windows 10/11 x64](https://img.shields.io/badge/Windows-10%2F11%20x64-0078D6.svg?logo=windows&logoColor=white)
![145 presets · 75 backends](https://img.shields.io/badge/providers-145%20presets%20%C2%B7%2075%20backends-2ea44f.svg)
![MIT license](https://img.shields.io/badge/license-MIT-green.svg)
![Rust + egui](https://img.shields.io/badge/built%20with-Rust%20%2B%20egui-orange.svg)

[![Download MountStorage v0.4.0](https://img.shields.io/badge/Download-MountStorage%20v0.4.0-2ea44f?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/KMCdev/MountStorage/releases/latest)
[![Watch demo](https://img.shields.io/badge/Watch%20demo-27%20s-6f42c1?style=for-the-badge&logo=youtube&logoColor=white)](#demo)

</div>

---

## Demo

<div align="center">

<video src="https://github.com/KMCdev/MountStorage/releases/download/v0.4.0/demo.mp4" poster="assets/demo-poster.png" controls muted autoplay loop playsinline width="100%">
  <img src="assets/demo.gif" alt="MountStorage animated demo">
</video>

<p align="center"><img src="assets/demo.gif" alt="MountStorage animated demo" width="100%"></p>

*27 s animated tour · looping GIF preview above · rendered from real MountStorage captures*

<a href="assets/demo.gif">GIF preview</a> · <a href="assets/demo.mp4">MP4 download</a>

</div>

## Screenshots

<table>
  <tr>
    <td width="33%"><img src="assets/screenshots/dashboard.png" alt="MountStorage dashboard with live mounts"></td>
    <td width="33%"><img src="assets/screenshots/provider-picker.png" alt="MountStorage provider picker"></td>
    <td width="33%"><img src="assets/screenshots/configure-s3-credentials.png" alt="MountStorage S3 configuration form"></td>
  </tr>
  <tr>
    <td><sub><b>Live mount dashboard</b> — status pills, PIDs, drive letters</sub></td>
    <td><sub><b>145 providers, searchable</b> — category chips and instant search</sub></td>
    <td><sub><b>Dynamic S3 configuration</b> — key pair, provider preset, advanced fields</sub></td>
  </tr>
  <tr>
    <td width="33%"><img src="assets/screenshots/provider-search.png" alt="Provider search results"></td>
    <td width="33%"><img src="assets/screenshots/configure-advanced.png" alt="Mount settings in the add account wizard"></td>
    <td width="33%"><img src="assets/screenshots/advanced-options.png" alt="Collapsed advanced provider options"></td>
  </tr>
  <tr>
    <td><sub><b>Find a provider fast</b> — search names, backends and keywords</sub></td>
    <td><sub><b>Mount settings</b> — remote name, drive letter, volume name</sub></td>
    <td><sub><b>Advanced options</b> — collapsed until you need them</sub></td>
  </tr>
</table>

## Why MountStorage?

rclone already talks to more cloud services than any other tool, but using several remotes as drive letters usually means hand-editing config files, remembering flags and babysitting console windows.

MountStorage turns that into a small Windows tray app:

- **Add any cloud from a form** built from the bundled rclone backend metadata — labels, help text, defaults, examples, required markers and advanced fields all come from the app itself.
- **Sign in through your browser** for OAuth providers, with a waiting window that watches the rclone log.
- **Mount at logon** with one Windows Task Scheduler task per remote, running rclone through a hidden helper so no console window flashes.
- **Stay out of the way** in the notification area; closing the window hides it while mounts keep running (an optional bottom-bar checkbox makes X exit instead).

## Features

- **145 curated provider presets** across **75 backends**, searchable with category chips: All, OAuth, S3, Password, API key, Special, Extra, Virtual.
- **Dynamic configuration wizard** generated from embedded `assets/providers.json` (taken from rclone-extra v1.76.1-extra): per-option type, default, help, example, required flag, password masking, boolean checkboxes and enum combos with editable fallback.
- **Two-step Add account flow**: pick a provider, then configure mount settings and connection fields on one clean page.
- **OAuth browser sign-in** with a waiting window, live last-log-line status, an *Open sign-in page* button and optional saved client ID/secret presets per backend.
- **S3-compatible presets** for 58 brands and generic endpoints: Amazon S3, Cloudflare R2, Wasabi, MinIO, Hetzner, Scaleway, OVHcloud, Storj (S3) and many more.
- **Multiple accounts**, each mapped to its own drive letter and volume label; drive-letter conflicts are caught before saving.
- **Per-account status pills**: `Running · PID`, `Stopped` and `Off`, refreshed from the live mount list.
- **Per-remote logon tasks** that keep the enabled/disabled state in sync with your account switches.
- **Tray-first behavior**: X hides to the notification area by default; tray *Open* restores the window; tray *Close* exits and stops managed mounts. The bottom-bar **Disable X → move to tray (show hidden icons)** checkbox (off by default) makes X exit and stop managed mounts instead.
- **CLI for scripting**: `--status`, `--on <remote>`, `--off <remote>` and `--sync`.
- **Legacy migration** from the old gdrive_manager config, OAuth presets and scheduled tasks.
- **Bundled rclone-extra**: the release zip ships `bin\rclone.exe` (v1.76.1-extra) so it works out of the box; a system rclone is used as a fallback.

## Supported providers & auth

The Add account wizard lists **145 curated presets** covering **75 backends**. Every form is generated at runtime from the embedded `assets/providers.json`; the catalog in `src/providers.rs` only layers on display names, fixed presets, auth kind, category and hints. Any bundled backend not explicitly listed still gets an auto-generated entry (category *Other*, with its auth kind inferred from its options), so nothing in the bundled rclone is hidden.

| Auth / setup | Presets | Examples |
| --- | ---: | --- |
| **OAuth** browser sign-in | 17 | Google Drive, Google Photos, Google Cloud Storage, Dropbox, Box, Microsoft OneDrive, pCloud, Yandex Disk, Mail.ru Cloud, Jottacloud, HiDrive, Huawei Drive, kDrive, Citrix ShareFile, premiumize.me, put.io, Zoho WorkDrive |
| **S3-compatible** key pairs | 58 | Amazon S3, Cloudflare R2, Wasabi, MinIO, Hetzner Object Storage, Scaleway, OVHcloud Object Storage, Storj (S3), DigitalOcean Spaces, Alibaba Cloud OSS, Tencent COS, IDrive e2, IBM COS, Linode, Synology C2, … and a generic **Amazon S3 (compatible)** entry |
| **Password** (host + username + password / key) | 34 | WebDAV, Nextcloud, ownCloud, Fastmail Files, Leviia Next, SFTP, FTP, SMB/CIFS, OpenStack Swift, OVHcloud Swift, Rackspace Cloud Files, Memset, Blomp, Infomaniak Swift, Hetzner Storage Box, rsync.net, MEGA, PikPak, Proton Drive, Seafile, Filen, Files.com, Internxt, Linkbox, OpenDrive, Uloz.to, Koofr, Digi Storage, iCloud Drive, Sia, Alist, … |
| **API key / token / cookie** | 22 | Terabox *(browser cookie)*, Alldebrid, Teldrive, Backblaze B2, 1Fichier, Cloudinary, dosya.dev, Drime, FileLu, GoFile, ImageKit, Internet Archive, Oracle Object Storage, Pixeldrain, QingStor, Quatrix, Shade, Storj (native), SugarSync, Azure Blob, Azure Files, Tardigrade |
| **Virtual wrappers** | 9 | Alias, Archive, Cache, Chunker, Combine, Compress, Crypt, Hasher, Union |
| **Local / special** | 5 | The local filesystem, Memory, HTTP, DOI, FileFabric |

<details>
<summary><strong>Catalog counts and category breakdown</strong></summary>

| Dimension | Counts |
| --- | --- |
| Curated presets | **145** (plus auto entries for any remaining bundled backend) |
| Backends in `assets/providers.json` | **75** (from rclone-extra v1.76.1-extra) |
| Categories | S3-compatible **58**, Cloud storage **46**, Protocols & servers **21**, Extra (rclone-extra) **4**, Local **2**, Virtual wrappers **9**, Other **5** |
| Auth methods | S3 **58**, Password **34**, API key/token **22**, OAuth **17**, Virtual **9**, Special **5** |

**rclone-extra backends** (category *Extra*, 4): Alist, Alldebrid, Teldrive, Terabox. Alist uses username/password; Alldebrid and Teldrive use an API key; Terabox expects a browser cookie value rather than an API key.

**Virtual wrappers** (9): Alias, Archive, Cache, Chunker, Combine, Compress, Crypt, Hasher and Union. These layer on top of other remotes instead of connecting to a cloud of their own.

</details>

## Quick Start

**Requirements:** Windows 10 or 11, x64.

1. Download **`MountStorage-v0.4.0-win64.zip`** from [Releases](https://github.com/KMCdev/MountStorage/releases/latest) and extract it to a writable folder you own.
2. Run `MountStorage.exe`. The zip is self-contained — no installer and no separate rclone download needed.
3. Click **+ Add account**, then search or pick a category in the provider picker.
4. Choose a provider and fill in the dynamic form. For OAuth providers, finish the browser sign-in while the waiting window is open; for S3-compatible brands, paste your access key ID and secret (presets fill endpoint/provider values for you).
5. Set the **remote name**, **drive letter** and **volume name**, then click **Add account**.
6. Click **Turn on** to mount now and enable auto-start at logon. The card switches to a green `Running · PID` pill.
7. Close the window with **X** — MountStorage hides to the tray and your mounts stay up. Use the tray icon to restore or quit. Tick **Disable X → move to tray (show hidden icons)** in the bottom bar if you want X to exit and stop managed mounts instead.

The release zip contains:

| File | Purpose |
| --- | --- |
| `MountStorage.exe` | GUI, CLI and mount helper in one binary |
| `bin\rclone.exe` | Bundled rclone-extra v1.76.1-extra |
| `setup-task.ps1` | Runs `MountStorage.exe --sync` to register or migrate logon tasks |
| `mountstorage.json` | Empty starter config (version 2, no accounts) |
| `README.md`, `LICENSE`, `NOTICE` | Documentation and license notices |

The release page also carries a standalone `MountStorage.exe`, the `demo.mp4` video and `SHA256SUMS.txt` with SHA-256 hashes for the zip, the standalone exe and the video.

> **Updating from a previous version?** Stop running mounts first (`MountStorage.exe --off <remote>`) so the helper releases its lock on `MountStorage.exe`, replace the exe, then turn the mounts back on (`--on <remote>`) and run `--sync`.

## Using the app

### Account cards

Each account is shown as a card with its drive-letter avatar, remote name, provider chip (provider · auth method), drive/volume/task line and a status pill:

| Pill | Meaning |
| --- | --- |
| **Running · PID** (green) | rclone is currently mounting this remote; the PID belongs to the rclone process |
| **Stopped** (amber) | The account is enabled for auto-start, but no mount process is running right now |
| **Off** (gray) | The account is disabled; its logon task is disabled too |

Card actions:

- **Turn on** — mounts the remote now and marks the account enabled (task enabled, auto-start at logon).
- **Turn off** — stops that remote's rclone mount and marks the account disabled (task disabled).
- **Open** — opens the mounted drive letter in File Explorer.
- **Reconnect** (OAuth accounts only) — runs rclone's OAuth reconnect flow for that remote.
- **Edit** — change the account's drive letter and volume name. For OAuth accounts the dialog also shows the **Client ID** and **Client secret** stored in rclone's config for that remote (the secret is masked and left blank to keep the current one); saving new credentials writes them to rclone's config and starts **Reconnect** so sign-in uses them. Drive letter and volume changes rewrite the scheduled task right away when the account is stopped, and apply after the next **Turn off** / **Turn on** when it is mounted.
- **Remove** — stops the mount, deletes the account's scheduled task and removes the account from `mountstorage.json`; the rclone remote itself is kept.
- **Cache files on disk** (checkbox, off by default) — turns rclone's VFS cache on for this account and stores the choice in `mountstorage.json`. When the account is stopped, the scheduled task is rewritten right away; when it is mounted, the change is saved and applies after the next **Turn off** / **Turn on**.

While a background job (startup sync, refresh, turn on/off, remove, OAuth follow-up) is running, actions are disabled and a busy indicator appears in the header.

### Add account wizard

1. **Choose provider** — search box, category chips and a scrollable list of provider cards showing auth method, category, note and an *Extra* badge for rclone-extra backends.
2. **Configure** — a *Mount* section (remote name, drive letter, volume name) and a *Connection* / *Sign in* section with dynamic fields. Required fields are marked with a red asterisk, help text is available on hover, booleans render as checkboxes, enums as combo boxes (editable where rclone allows custom values), and secrets are masked. Fixed catalog presets are shown as read-only chips. Invalid fields get a red outline.
   - Non-OAuth providers tuck less common fields under a collapsed **Advanced options** header.
   - OAuth providers show an **OAuth client preset** section: choose *None* or a saved preset for that backend, name a new preset, and save or delete it. A **Saved presets** list below shows every saved preset across all backends, each with its own **Delete** button (works for other backends too, not just the current provider). **Google Drive** requires your own Client ID and Client secret (rclone's shared Drive client is retired; a blank pair fails at token exchange).

### OAuth waiting window

When an OAuth sign-in starts, a small window titled *Sign in to \<provider\>* shows a spinner, the latest log line, an **Open sign-in page** button (in case the browser did not open) and **Cancel**.

### Tray behavior

- **X** on the window hides MountStorage to the notification area by default; mounts stay active. (If the tray icon cannot be created, X exits instead.)
- **Disable X → move to tray (show hidden icons)** — optional checkbox in the bottom bar, off by default. When checked, X performs a full shutdown instead: it removes the tray icon immediately, cancels any in-progress OAuth sign-in, stops managed rclone mounts and aligns task enabled states, like tray *Close*. The choice is saved as `disable_close_to_tray` in `mountstorage.json` and the checkbox is disabled while a background job runs.
- **Left-click / double-click** the tray icon restores the window.
- **Right-click → Open** restores the window.
- **Right-click → Close** exits the app, cancels any in-progress OAuth sign-in and stops all managed rclone mounts. Task enabled states stay aligned with `mountstorage.json`.

## How mounting works

Each account maps to one rclone remote and one drive letter. For every account, MountStorage keeps a Windows Task Scheduler task that runs at logon for the current user:

- The task is named **`Rclone Google Drive Mount`** for the legacy `gdrive` account, otherwise **`Rclone Mount <remote>`**.
- Its action launches the mount helper before any window or tray code loads:

```text
MountStorage.exe --mount-helper "<rclone>" mount <remote>: <letter>: --vfs-cache-mode off --links --volname "<volume>" --no-console
```

- `--vfs-cache-mode` is `off` by default (no local cache). When **Cache files on disk** is enabled for the account, the task uses `full` instead:

```text
MountStorage.exe --mount-helper "<rclone>" mount <remote>: <letter>: --vfs-cache-mode full --links --volname "<volume>" --no-console
```

- The task XML carries the marker **`[mountstorage-helper-v4]`** in its description. Tasks without the current helper format (including old `gdrive_manager` v2 helper tasks) are recreated automatically on `--sync` or app startup. A task whose cache mode, drive letter or volume name does not match the account is also rewritten — on `--sync`, or right away when the checkbox or the **Edit** values change while the account is stopped.
- The helper starts rclone with no console window, waits for it and exits with rclone's exit code. Because the helper **stays running while the drive is mounted**, it locks `MountStorage.exe` on disk — stop the mounts before replacing the executable.
- **Turn on / `--on`** enables the task and starts the mount now; **Turn off / `--off`** stops the mount and disables the task.

**Migration:** on launch or `--sync`, if the legacy `gdrive_manager.json` or `gdrive_oauth_presets.json` exist they are read once and converted to `mountstorage.json` and `mountstorage_oauth_presets.json`, and old scheduled tasks are rewritten to the helper format.

## Command line

```powershell
MountStorage.exe --status          # print each account's mount state, enabled flag and PID
MountStorage.exe --on <remote>     # mount now and mark enabled (task enabled)
MountStorage.exe --off <remote>    # stop the mount and mark disabled (task disabled)
MountStorage.exe --sync            # resolve rclone, create/migrate logon tasks, save pending config
```

`setup-task.ps1` simply runs `MountStorage.exe --sync`. The GUI build uses the Windows GUI subsystem, so stdout stays empty; every CLI run appends its results to **`manager.log`** next to the exe. Exit code `0` means success and non-zero means failure.

## Files & security

| File | What it holds |
| --- | --- |
| `mountstorage.json` | Account config next to the exe (version 2): `rclone_path`, `disable_close_to_tray` (off by default; when true, X exits instead of hiding to the tray) plus each account's backend, provider label, auth kind, remote, drive letter, volume name, enabled flag, task name and VFS cache flag (`vfs_cache`, off by default) |
| `mountstorage_oauth_presets.json` | Saved OAuth client ID / client secret presets. `client_secret` is encrypted with Windows DPAPI (bound to the current Windows user on this machine) as an `enc:v1:` value; `client_id` stays plain text |
| `oauth_<remote>.log` | Temporary per-remote OAuth sign-in log written while a browser sign-in runs; deleted when the flow ends and stale ones are scrubbed at startup |
| `manager.log` | Append-only app and CLI log |
| `bin\rclone.exe` | Bundled rclone-extra v1.76.1-extra |
| `assets\providers.json` | Embedded backend metadata (compiled into the exe) |
| `%APPDATA%\rclone\rclone.conf` | rclone's own configuration, including remote tokens and credentials |

**Keep these local.** `mountstorage.json`, `mountstorage_oauth_presets.json`, `manager.log` and `rclone.conf` can contain credentials or tokens; OAuth sign-in logs are temporary and removed automatically when a sign-in ends (stale ones are scrubbed at startup). None of these files should be committed or shared — they are listed in `.gitignore`. Preset client secrets are DPAPI-encrypted and only readable by the same Windows user on the same machine; if a preset secret can no longer be decrypted (for example after moving the file to another PC or user), re-enter it in the Add wizard. Prefer app passwords for WebDAV, Nextcloud, ownCloud, Fastmail Files and similar hosts, and revoke credentials you no longer use.

## Build from source

Tested with Rust **1.95.0** (`x86_64-pc-windows-msvc`).

```powershell
git clone https://github.com/KMCdev/MountStorage.git
cd MountStorage

# 1. Provide rclone-extra v1.76.1-extra (excluded from git because it is ~85 MB):
#    download it from https://github.com/gulp79/rclone-extra and place it at bin\rclone.exe

# 2. Run tests and build the release binary
rustup run 1.95.0-x86_64-pc-windows-msvc cargo test --release
rustup run 1.95.0-x86_64-pc-windows-msvc cargo build --release
Copy-Item -Force .\target\release\mountstorage.exe .\MountStorage.exe
```

- The test suite has **75 tests**.
- If `bin\rclone.exe` is missing, the app falls back to `rclone.exe` next to the exe, a saved `rclone_path`, `rclone` on `PATH`, WinGet Links, `Program Files\rclone` and scoop shims. Some backends only exist in rclone-extra, so the bundled binary is recommended.
- **Replacing a running copy:** if MountStorage is already managing mounts, its helper locks `MountStorage.exe`. First run `.\MountStorage.exe --off <remote>` for each mounted remote, copy the new exe over `MountStorage.exe`, then restore with `.\MountStorage.exe --on <remote>` and run `.\MountStorage.exe --sync`.
- **Fresh config note:** when building and running from source with no `mountstorage.json` and no legacy config present, the app seeds a sample `gdrive` account on drive `G:` so the window is not empty. Remove it with the card's *Remove* button (or edit `mountstorage.json`) before adding your own accounts.

## Troubleshooting

- **Sign-in seems stuck or fails** — the status banner and `manager.log` show rclone's most useful line from the tail of the temporary `oauth_<remote>.log` (preferring the last `Fatal error:` line), with any token or secret values redacted to `[redacted]`. The temporary log is deleted when the sign-in flow ends. Click *Open sign-in page* if the browser did not open.
- **A saved OAuth preset has no Client secret** — preset secrets are encrypted with Windows DPAPI for the current Windows user and machine. If the presets file was copied from another PC or user, the secret cannot be decrypted and is left empty (a warning is written to `manager.log`); re-enter the Client secret and save the preset again.
- **`invalid_client` / "The provided client secret is invalid"** — the remote's stored OAuth client secret in `rclone.conf` does not match its Client ID (or the client was rotated/removed in the provider console). Google Drive also requires your own Client ID and Client secret when adding the account (rclone's shared Drive client is retired). Open **Edit** on the account, enter the matching Client ID and Client secret, and save: both are written to rclone's config and **Reconnect** starts with the new client.
- **`didn't find section in config file`** — the typed remote name differs in letter case from the section in rclone's config. Remote names are matched exactly (rclone config sections are case-sensitive); use the exact casing shown by `rclone listremotes`, or pick another name to create a new remote.
- **"Remote already exists"** — an existing rclone remote that already connects is adopted without re-authentication. An OAuth remote without a valid token runs `config reconnect` instead of `config create`; a backend type mismatch is reported instead of overwritten.
- **New non-OAuth account fails** — the app runs `config create` hidden and then tests the connection with `rclone lsd`; on failure it removes the newly created remote again so nothing is left half-configured. Re-check the credentials and try again.
- **Drive letter rejected** — letters already used by Windows or by another MountStorage account are refused; pick a free letter.
- **WebDAV / Nextcloud / ownCloud / Fastmail sign-in fails** — use an app password instead of your account login password.
- **Fresh source build shows a `gdrive` account on `G:`** — that is only the seed config described above; remove it and add your real accounts.
- **Automation and accessibility** — the egui interface is custom-drawn and cannot be clicked through UI Automation or screen readers. Use the CLI (`--status`, `--on`, `--off`, `--sync`) for scripted or assistive workflows.
- **rclone not found** — place the bundled rclone-extra at `bin\rclone.exe`, or make `rclone.exe` available on `PATH`.

## Credits & License

- **MountStorage** © 2026 KMCdev — released under the [MIT License](LICENSE).
- **rclone** and **rclone-extra** — MIT License, © 2012 Nick Craig-Wood and contributors. See [NOTICE](NOTICE) for the full upstream license text. The release zip bundles rclone-extra v1.76.1-extra (`bin\rclone.exe`), which adds backends such as Alist, Alldebrid, Teldrive and Terabox.
  - rclone-extra: <https://github.com/gulp79/rclone-extra>
  - rclone: <https://rclone.org> · <https://github.com/rclone/rclone>

MountStorage is an independent wrapper and is not affiliated with or endorsed by the rclone project.
