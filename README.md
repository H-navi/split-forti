# SplitForti

**English** | [Bahasa Indonesia](README.id.md)

A Windows desktop application for managing **OpenConnect** VPNs with a controlled **split tunnel**. Only the internal pages you list in the **global allowlist** (IPv4 wildcards such as `10.*`, domains/domain wildcards such as `*.domain.com`, URLs, IPs, or CIDRs) are routed through the VPN; all other internet traffic keeps using your regular connection. **openfortivpn**, **OpenConnect**, and **FortiClient** XML exports (single or all SSL-VPN connections) can be imported and converted automatically.

Built with **Rust + Tauri v2** and a local web interface with no Node.js build step.

## Key features

- **Bilingual interface** in English and Indonesian. Switch using the **EN/ID** buttons in the sidebar; the choice is saved and restored on the next launch. When no preference is saved, the app uses Indonesian if the browser/Windows language is Indonesian and English otherwise.
- **Global allowlist** (shared by all profiles) supporting IPv4 wildcards (`10.*`, `192.168.*`, `10.1.2.*`), CIDRs (`10.0.0.0/8`), IPs (`10.1.2.3`), URLs (`https://intranet.example.co.id/page`), domains (`gitlab.example.co.id`), or domain suffixes (`.example.co.id` / `*.domain.com`). IPv4 wildcard patterns are normalized to CIDRs.
- **IPv4 split tunnel**: routes are created only for listed IPs/CIDRs; domains are routed using **Windows NRPT** to the VPN-provided internal DNS, and that DNS server is automatically given a `/32` route through the VPN.
- **Automatic import** of `openfortivpn` config/CLI, `openconnect` config/CLI, and `FortiClient` XML exports (including decrypting `EncX` values with an export password and converting 64-character SHA-256 hex certificate fingerprints to `pin-sha256:`). FortiClient XML exports with multiple SSL-VPN connections can be imported together via **Import All Connections**.
- **Interactive authentication**: passwords are sent over `stdin`; OTP/2FA/challenge prompts are captured from `openconnect` output and shown in a dialog.
- **Secure passwords** stored in Windows Credential Manager (via the `keyring` crate); passwords/OTPs are never written to the profile JSON or logs.
- **Built-in TOTP/2FA generator**: optionally configure TOTP per profile (Base32 secret, issuer/account, 6–8 digits, 15–300 s period; default 6 digits/30 s). The TOTP secret is stored in Windows Credential Manager under a key separate from the password and is never written to `profiles.json`, logs, backups, or diagnostics; the editor can test or remove it. When an OTP prompt appears, the code for the related profile is filled in automatically and can still be edited or entered manually.
- **Saved profiles** in `%APPDATA%\SplitForti\profiles.json`, with atomic writes.
- **Profile management**: search profiles by name, gateway, username, group, tag, auth group, or protocol; filter by group or tag; sort by custom order (lower numbers first), name (A-Z), or last used; and duplicate a profile with a new ID. Profiles support an optional group, comma-separated tags, a custom sort order, and an automatic last-used timestamp after a successful connect. Duplicating never copies saved passwords/secrets or TOTP configuration (the copy starts without a saved password), sort/filter/search preferences are saved in `localStorage` (`splitforti.profileView`), and older `profiles.json` files load without data loss (legacy profiles receive a stable order).
- **Settings page** with preferences saved atomically in `%APPDATA%\SplitForti\settings.json` and safe defaults when the file is missing or corrupt: UI language synced with the backend, start with Windows (`HKCU\...\Run`), start minimized to tray (`--minimized`), automatic update checks, close-to-tray behavior, notifications, auto-connect, and auto-reconnect.
- **Backup & restore**: export profiles, the global allowlist, and relevant app settings to a versioned JSON file (`splitforti-backup` v1) from Settings; passwords, TOTP secrets, tokens, `last_profile_id`, and Windows Credential Manager contents are never exported (TOTP metadata is kept for reference only, and importing it requires entering the secret again). Import with **Merge** (add new profiles, skip duplicates by name/gateway/username, keep existing entries) or **Replace** (automatically copies the old `profiles.json` and `settings.json` to `%APPDATA%\SplitForti\backups` with a timestamp before replacing everything). Corrupt files, unknown formats/versions, and schema errors are rejected without changing existing data, and skipped entries are reported. Each export also leaves a copy in `%APPDATA%\SplitForti\backups` and downloads the JSON file.
- **Log controls & redacted diagnostics**: search logs by text, filter by stream (`app`/`stdout`/`stderr`), pause auto-scroll, and save the filtered, redacted log to a location you choose via a native Save dialog. The diagnostics bundle (`splitforti-diagnostics` v1, plain text) shows a contents summary first—app version, distribution mode, connection status, concise adapter/route/NRPT probe info, allowlist counts, and log entries—before saving. Passwords, OTP, tokens, cookies, `Authorization` headers, and other secret patterns are redacted automatically, and pausing/exporting logs or diagnostics never affects the VPN connection.
- **Network & allowlist diagnostics panel**: in the **Logs** tab, run read-only checks with explicit timeouts for gateway TCP connectivity, VPN adapter status, route to host, NRPT/internal DNS, and domain resolution. The panel also tests any IP, domain, or URL against the global allowlist using the same parser and routing logic as Connect (showing matched rules and whether traffic uses the VPN or NRPT DNS), detects proxy conflicts from WinHTTP, WinINET, and `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` (including local proxies that can make `git clone`/`curl` hang), and copies the redacted report. The same network diagnostics section is included in the saved diagnostics bundle. It remains usable while the VPN is disconnected and never changes system configuration.
- **Auto-connect & auto-reconnect**: when enabled, startup connects to the last profile that successfully started a session if the profile, global allowlist, and saved password are still valid (otherwise it is skipped with a warning). Unexpected VPN drops trigger up to 5 reconnect attempts with exponential backoff (3s, 6s, 12s, 24s, 48s); status appears in the dashboard, sidebar, alert box, window title, and tray tooltip. Sleep/resume and local network changes trigger an immediate reconnect when possible, while **Disconnect VPN** / **Cancel Reconnect** stops the loop until the next manual connect.
- **Embedded OpenConnect sidecar** (OpenConnect 9.21 + DLLs + `wintun.dll` + `vpnc-script-win.js` + `splitforti-script.js`), with no FortiClient and no WSL required. On first launch, the embedded resource archive is extracted to `%LOCALAPPDATA%\SplitForti\resources\<version>`, so the portable distribution is just a single `splitforti.exe` file.
- **System tray**, OTP modal, global **Allowlist** menu with live preview, console log, and real-time connection status.
- **Quick tray actions & native notifications**: the tray menu shows live connection status and offers **Connect/Disconnect** for the last profile (or **Cancel Reconnect** while waiting), show window, and quit, and works even when the main window is hidden. Native Windows notifications follow the active EN/ID language for connect, disconnect, failure, OTP/challenge prompts, auto-reconnect, and available updates; clicking one opens the relevant window or modal. Notifications never include passwords or OTPs, duplicate notifications are suppressed, and disabling desktop notifications in Settings suppresses all toasts.
- **Connection step details**: while connecting, the modal shows preflight progress (step 1/6) and the dashboard shows a panel with six real steps (Preparing connection, Starting OpenConnect, Authentication & verification, Establishing tunnel, Applying routes & DNS, Session ready) along with backend stage details. After a connection is cancelled/disconnected, another profile can be connected immediately without restarting and the modal button returns to its idle state.
- **Signed automatic updates** through the official Tauri updater `latest.json` manifest on GitHub Releases, supporting two distribution modes: **NSIS installer** (`SplitForti_<version>_x64-setup.exe`) and **single-file portable** (`splitforti.exe`). Check the version from the **Check for Updates** button in the sidebar, read release notes, download with a progress bar, then install and relaunch. The minisign signature and signed version are verified before the file is installed; installation is refused while the VPN is connected.
- **UAC**: the executable is built with an `asInvoker` manifest; on launch, a confirmation dialog appears asking **Run as Administrator?**. If chosen, the app relaunches through UAC (`runas`) so it can create the Wintun adapter, routes, and NRPT rules. You can also continue without Administrator to manage profiles/allowlist.

## Quick start

Prerequisites for building from source:

- Windows 10/11 x64
- Rust stable (`x86_64-pc-windows-msvc`)
- Visual Studio 2022 Build Tools (C++ workload)
- WebView2 Runtime (already available on Windows 11)
- (optional) Tauri CLI v2 to create an installer: `cargo install tauri-cli --version "^2" --locked`

```powershell
# run in development mode (Administrator confirmation appears inside the app)
cargo run --manifest-path src-tauri/Cargo.toml

# or build the NSIS installer
cargo install tauri-cli --version "^2" --locked
cargo tauri build
```

Running tests:

```powershell
cargo test --manifest-path src-tauri/Cargo.toml
```

Building a single-file portable executable (without Tauri CLI):

```powershell
cargo build --release --manifest-path src-tauri/Cargo.toml
```

The result, `src-tauri/target/release/splitforti.exe`, already embeds the OpenConnect resources, DLLs, `wintun.dll`, and scripts. Copy that single file anywhere; on first launch the resources are extracted to `%LOCALAPPDATA%\SplitForti\resources\<version>`. `SPLITFORTI_RESOURCES` and a `resources\` folder next to the executable still work as manual overrides.

Building the installer produces files in `src-tauri/target/release/bundle/nsis/` (the installer also just copies the executable because the resources are already embedded). Launch the built app, click **Run as Administrator** in the confirmation dialog shown on startup and approve the UAC prompt (or choose **Continue Without Administrator** to only manage profiles/allowlist), then:

1. Click **Import Configuration** and choose an `openfortivpn`/`openconnect` configuration file or a `FortiClient` XML export, or click **Add Profile**. For multi-connection FortiClient XML files, click **Preview** then **Import All Connections (N)**.
2. Open the **Allowlist** tab and fill in the global internal pages list (one entry per line), for example:

   ```text
   10.*
   192.168.*
   .pln.co.id
   gitlab.pln.co.id
   ```

3. Save the allowlist, save the profile, and enter the password (check the option to save it to Credential Manager if needed).
4. Click **Connect VPN** (or **Connect** on a profile card). The button shows **Preparing...** with step 1/6 progress, then the dashboard shows the live step panel while connecting until **Session ready**. If the server requests an OTP, enter the code in the dialog that appears; when the profile has a saved TOTP secret, the code is filled in automatically and can be refreshed or edited manually.
5. Click **Disconnect VPN** to stop the VPN and clean up NRPT rules. You can immediately connect another profile once the status returns to **Disconnected**.

## Application updates and releases

SplitForti checks for updates from the static Tauri updater manifest:

```text
https://github.com/H-navi/split-forti/releases/latest/download/latest.json
```

The manifest contains two targets:

| Target | File | Used by |
| --- | --- | --- |
| `windows-x86_64` | `SplitForti_<version>_x64-setup.exe` | Apps installed via the NSIS installer (detected by the presence of `uninstall.exe` in the app folder). The plugin runs the passive installer `/passive /UPDATE`, then NSIS relaunches the app. |
| `windows-x86_64-portable` | `splitforti.exe` | Single-file portable apps. The new executable is written to `.SplitForti-<version>-update.exe` in the same folder, then a PowerShell helper waits for the old process to exit, replaces `splitforti.exe`, and relaunches the app. The executable folder must be writable. |

Every artifact is signed with minisign using the project's updater private key. The public key is embedded in `src-tauri/tauri.conf.json` (`plugins.updater.pubkey`); the private key **must not** be committed and is stored locally at `%USERPROFILE%\.tauri\splitforti.key`. The configuration uses `requireSignedVersion: true`, so the trusted comment containing `version:<version>` must match the `version` in `latest.json`; a forged manifest cannot pair a higher version with an old artifact.

### Building release assets

Bump the same version in `src-tauri/Cargo.toml` and `src-tauri/tauri.conf.json` (e.g. `0.2.0`), commit, then run the release script:

```powershell
# key is at %USERPROFILE%\.tauri\splitforti.key with an empty password
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 -Notes "Connection fixes and new features."
```

The script builds the NSIS installer (with automatic `.sig` from `createUpdaterArtifacts: true`) and the portable executable, signs both again with `--app-version`, then writes the manifest to `src-tauri/target/release/release-assets/`:

```text
latest.json
splitforti.exe + splitforti.exe.sig
SplitForti_<version>_x64-setup.exe + SplitForti_<version>_x64-setup.exe.sig
```

If the private key has a password or is stored elsewhere, use `-KeyPath` and `-KeyPassword` (or the `TAURI_SIGNING_PRIVATE_KEY_PATH`/`TAURI_SIGNING_PRIVATE_KEY` and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` env vars). For a new key:

```powershell
cargo tauri signer generate -w "$env:USERPROFILE\.tauri\splitforti.key" --ci -p ""
# copy the contents of .key.pub into plugins.updater.pubkey in src-tauri/tauri.conf.json
```

Create a GitHub release with tag `v<version>` (not a prerelease/draft) and upload **all** files in `release-assets/`:

```powershell
gh release create v0.2.0 src-tauri\target\release\release-assets\* --title "SplitForti v0.2.0" --notes-file release-notes.md
```

Make sure `latest.json` is uploaded too, because the `releases/latest/download/latest.json` endpoint is only found on the latest non-prerelease release. If the private key is lost, already-installed apps cannot receive signed updates from a new key until users reinstall a version containing the new `pubkey`.

Note: development builds (`cargo run`/debug) may check for updates but refuse installation. Installation is also refused when the VPN is not **Disconnected**.

## Supported import formats

| Source | Example keys/options | Conversion notes |
| --- | --- | --- |
| openfortivpn config | `host`, `port`, `username`, `realm`, `password`, `trusted-cert`, `set-routes`, `set-dns` | 64-character hex `trusted-cert` → `pin-sha256:<base64>`; `no-routes`/`set-routes=0` does not add the default route; without `set-routes=0` and without an allowlist, `0.0.0.0/0` is added to preserve the original full-tunnel behavior. |
| openfortivpn CLI | `openfortivpn vpn.example.com:10443 -u alice --trusted-cert ...` | Main options are mapped; `-c` is not read automatically. |
| OpenConnect config | `protocol`, `server`, `user`, `servercert`, `authgroup`, `mtu`, `no-dtls` | `script`/`interface` are replaced by the SplitForti engine. |
| OpenConnect CLI | `openconnect --protocol=fortinet --no-dtls --servercert=pin-sha256:... --user=... vpn.example.com:10443` | Supports `--option=value`, `--option value`, and `-u`. |
| FortiClient XML export | `<forticlient_configuration ...>` with `<server>`, `<username>EncX ...</username>`, `<preferred_dtls_tunnel>`, `Sslvpn\Tunnels\...` | Fill in the **FortiClient export password** to decrypt `EncX` (AES-128-CTR + PBKDF2-HMAC-SHA1, UTF-8 username and UTF-16LE stored password). If the file contains multiple SSL-VPN connections, choose one connection for **Save Profile**, or click **Import All Connections (N)** to import all valid SSL-VPN connections at once; IPsec connections and invalid gateways are skipped with warnings. Add internal pages under the **Allowlist** tab. |

Optional allowlist keys are also recognized during import: `routes` / `split-routes` / `subnets` / `allowlist` for IPs/CIDRs and `internal-domains` / `domains` / `split-dns` / `search-domains` for domains. Imported allowlist entries are merged into the global allowlist (without duplicates).

## Project structure

```text
.
├── README.md                     # overview and quick start (English)
├── README.id.md                  # overview and quick start (Bahasa Indonesia)
├── scripts/
│   └── build-release.ps1         # build installer + portable, sign, write latest.json
├── src-tauri/
│   ├── Cargo.toml
│   ├── build.rs
│   ├── app.manifest              # asInvoker; elevated via launch confirmation
│   ├── tauri.conf.json
│   ├── capabilities/default.json
│   ├── icons/
│   ├── resources/
│   │   ├── openconnect/          # openconnect.exe, DLLs, wintun.dll, vpnc-script-win.js
│   │   └── scripts/              # splitforti-script.js (split-tunnel wrapper)
│   ├── src/                      # Rust backend (including update.rs)
│   └── tests/fixtures/           # script test fixtures
└── ui/                           # static frontend (HTML/CSS/JS; i18n.js for English/Indonesian)
```

## Security and limitations

- The app asks for Administrator confirmation on launch; without Administrator privileges, VPN connections are refused by preflight (elevation is checked before connecting).
- Only IPv4 is supported for split routes and internal DNS. IPv6 from the server is disabled on the VPN adapter so it cannot take over the default route.
- A server certificate pin is strongly recommended. Without a pin, `openconnect` uses the system CA validation.
- Internal domains require internal DNS provided by the VPN server. If the server does not provide DNS and there are no IPs/CIDRs, the connection is considered failed (it never silently falls back to a full tunnel).
- `openconnect.exe` is terminated on **Disconnect VPN**; the OS destroys the Wintun adapter along with its routes. NRPT rules and gateway host routes are cleaned up by the app. Any leftover rules from a crash are cleaned up the next time the app starts.
- Updates are only installed after the minisign signature and the signed version are verified against the app's embedded public key; the manifest is downloaded over HTTPS. Portable mode writes a temporary executable in the application folder (not the user's temp folder) and runs the PowerShell helper through `-EncodedCommand`, so it does not use a modifiable temp script. Portable mode requires the executable folder to be writable; if it is not, use the NSIS installer.
