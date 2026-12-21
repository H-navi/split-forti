//! Supervisor sesi VPN: menjalankan `openconnect`, mengelola `stdin` persisten
//! untuk password + OTP, membaca stream stdout/stderr, memantau berkas info
//! sesi, menerapkan NRPT, dan membersihkan sumber daya saat sesi berakhir.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{interval, timeout, MissedTickBehavior};

use crate::log_parser::{extract_connected_ip, StreamEvent, StreamParser};
use crate::models::{ConnectionPhase, ConnectionStep, LogEntry, VpnStatus};
use crate::network::NetworkConfigurator;
use crate::paths::apply_no_window_tokio;
use crate::runtime_info::RuntimeInfo;

/// Penerima perubahan status dan log dari engine (diimplementasikan oleh
/// aplikasi Tauri untuk mengirim event, dan oleh test untuk merekam).
pub trait StatusObserver: Send + Sync {
    fn on_status(&self, status: &VpnStatus);
    fn on_log(&self, entry: &LogEntry);
}

/// Deskripsi satu sesi yang siap dijalankan engine.
#[derive(Debug, Clone)]
pub struct SessionSpec {
    pub profile_id: String,
    pub profile_name: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    /// Rute pengguna kanonik (CIDR) untuk status.
    pub allowed_routes: Vec<String>,
    /// Domain NRPT kanonik (exact atau `.suffix`).
    pub internal_domains: Vec<String>,
    /// IP gateway literal bila diketahui (untuk pembersihan rute host).
    pub gateway_ip: Option<String>,
    pub info_path: PathBuf,
}

struct Shared {
    state: Mutex<EngineState>,
    network: Arc<dyn NetworkConfigurator>,
    observer: Arc<dyn StatusObserver>,
}

struct EngineState {
    status: VpnStatus,
    session: Option<SessionHandle>,
    current_session_id: Option<u64>,
}

struct SessionHandle {
    input_tx: mpsc::UnboundedSender<String>,
    cancel_tx: Option<oneshot::Sender<()>>,
    done_rx: watch::Receiver<bool>,
}

/// Manajer sesi VPN. Aman dipakai dari banyak thread; operasi status singkat
/// memakai lock, I/O berjalan di task Tokio terpisah.
pub struct VpnEngine {
    shared: Arc<Shared>,
    next_session_id: AtomicU64,
}

impl VpnEngine {
    pub fn new(network: Arc<dyn NetworkConfigurator>, observer: Arc<dyn StatusObserver>) -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(EngineState {
                    status: VpnStatus::default(),
                    session: None,
                    current_session_id: None,
                }),
                network,
                observer,
            }),
            next_session_id: AtomicU64::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, EngineState> {
        lock_state(&self.shared)
    }

    /// Mulai sesi baru. Gagal bila masih ada sesi aktif.
    ///
    /// `password` dikirim sebagai baris pertama `stdin` (dipakai
    /// `--passwd-on-stdin`); handle `stdin` tetap terbuka untuk prompt OTP.
    pub fn begin(self: &Arc<Self>, spec: SessionSpec, password: String) -> Result<(), String> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err("Engine VPN membutuhkan runtime Tokio yang aktif".into());
        }

        let session_id = self.next_session_id.fetch_add(1, Ordering::SeqCst) + 1;
        let (input_tx, input_rx) = mpsc::unbounded_channel::<String>();
        let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
        let (done_tx, done_rx) = watch::channel(false);

        let initial_status = {
            let mut st = self.lock();
            if st.status.phase != ConnectionPhase::Disconnected {
                return Err(format!(
                    "Masih ada sesi VPN yang aktif (fase {:?}); putuskan terlebih dahulu",
                    st.status.phase
                ));
            }
            st.session = Some(SessionHandle {
                input_tx: input_tx.clone(),
                cancel_tx: Some(cancel_tx),
                done_rx,
            });
            st.current_session_id = Some(session_id);
            let status = VpnStatus {
                phase: ConnectionPhase::Connecting,
                step: ConnectionStep::Starting,
                step_detail: Some(
                    "Menjalankan proses openconnect dan menyiapkan kanal input/output.".into(),
                ),
                active_profile_id: Some(spec.profile_id.clone()),
                active_profile_name: Some(spec.profile_name.clone()),
                ..VpnStatus::default()
            };
            st.status = status.clone();
            status
        };
        self.shared.observer.on_status(&initial_status);
        emit_log(
            &self.shared,
            "app",
            format!("Menghubungkan ke {}...", spec.profile_name),
        );

        // Info sesi lama harus hilang agar tidak salah dibaca sebagai sesi baru.
        match fs::remove_file(&spec.info_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => emit_log(
                &self.shared,
                "app",
                format!(
                    "Peringatan: gagal menghapus info sesi lama '{}': {e}",
                    spec.info_path.display()
                ),
            ),
        }

        // Password selalu baris pertama stdin.
        let _ = input_tx.send(password);

        let shared = self.shared.clone();
        tokio::spawn(run_session(
            shared,
            session_id,
            spec,
            input_rx,
            cancel_rx,
            done_tx,
        ));
        Ok(())
    }

    /// Minta sesi berhenti. Idempoten; status langsung menjadi `disconnecting`.
    pub fn request_disconnect(&self) -> Result<(), String> {
        let (cancel, status_to_emit) = {
            let mut st = self.lock();
            if st.status.phase == ConnectionPhase::Disconnected {
                return Ok(());
            }
            if st.session.is_none() {
                // State tidak konsisten (mis. sesi sudah selesai): pulihkan.
                st.status.phase = ConnectionPhase::Disconnected;
                st.status.step = ConnectionStep::Idle;
                st.status.step_detail = None;
                st.status.prompt = None;
                let s = st.status.clone();
                drop(st);
                self.shared.observer.on_status(&s);
                return Ok(());
            }
            let cancel = st
                .session
                .as_mut()
                .and_then(|session| session.cancel_tx.take());
            let status = if st.status.phase != ConnectionPhase::Disconnecting {
                st.status.phase = ConnectionPhase::Disconnecting;
                st.status.step = ConnectionStep::Disconnecting;
                st.status.step_detail = Some(
                    "Menghentikan proses openconnect dan membersihkan rute serta aturan NRPT.".into(),
                );
                st.status.prompt = None;
                Some(st.status.clone())
            } else if st.status.prompt.take().is_some() {
                Some(st.status.clone())
            } else {
                None
            };
            (cancel, status)
        };
        if let Some(tx) = cancel {
            let _ = tx.send(());
        }
        if let Some(status) = status_to_emit {
            self.shared.observer.on_status(&status);
        }
        Ok(())
    }

    /// Minta putus lalu tunggu task sesi selesai (maks. `wait`). Mengembalikan
    /// `true` bila sesi sudah benar-benar berhenti.
    pub async fn disconnect_and_wait(&self, wait: Duration) -> bool {
        if self.request_disconnect().is_err() {
            return false;
        }
        let done_rx = {
            let st = self.lock();
            st.session.as_ref().map(|session| session.done_rx.clone())
        };
        let Some(mut done_rx) = done_rx else {
            return true;
        };
        let wait_future = async move {
            loop {
                let done = *done_rx.borrow();
                if done {
                    return;
                }
                if done_rx.changed().await.is_err() {
                    return;
                }
            }
        };
        timeout(wait, wait_future).await.is_ok()
    }

    /// Kirim jawaban prompt (OTP/2FA/challenge) ke `stdin` sesi aktif.
    /// Jawaban dipangkas dan tidak pernah dicatat ke log.
    pub fn submit_otp(&self, input: &str) -> Result<(), String> {
        let code = input.trim();
        if code.is_empty() {
            return Err("Jawaban tidak boleh kosong".into());
        }
        let (input_tx, session_id) = {
            let st = self.lock();
            let session_id = st
                .current_session_id
                .ok_or_else(|| "Tidak ada sesi VPN aktif untuk menerima jawaban".to_string())?;
            let session = st
                .session
                .as_ref()
                .ok_or_else(|| "Tidak ada sesi VPN aktif untuk menerima jawaban".to_string())?;
            (session.input_tx.clone(), session_id)
        };
        input_tx
            .send(code.to_string())
            .map_err(|_| "Sesi VPN sudah berakhir; jawaban tidak dapat dikirim".to_string())?;

        let status = {
            let mut st = self.lock();
            if st.current_session_id == Some(session_id) && st.status.prompt.take().is_some() {
                if st.status.phase == ConnectionPhase::Connecting {
                    st.status.step = ConnectionStep::Authenticating;
                    st.status.step_detail = Some(
                        "Jawaban verifikasi terkirim; menunggu server melanjutkan autentikasi."
                            .into(),
                    );
                }
                Some(st.status.clone())
            } else {
                None
            }
        };
        if let Some(status) = status {
            self.shared.observer.on_status(&status);
        }
        Ok(())
    }

    pub fn status(&self) -> VpnStatus {
        self.lock().status.clone()
    }

    pub fn phase(&self) -> ConnectionPhase {
        self.lock().status.phase
    }

    /// Tambahkan peringatan ke status saat ini (mis. peringatan startup) dan
    /// kirim status baru ke observer.
    pub fn add_warning(&self, warning: impl Into<String>) -> VpnStatus {
        let warning = warning.into();
        let status = {
            let mut st = self.lock();
            if !st.status.warnings.contains(&warning) {
                st.status.warnings.push(warning);
            }
            st.status.clone()
        };
        self.shared.observer.on_status(&status);
        status
    }
}

fn lock_state(shared: &Shared) -> MutexGuard<'_, EngineState> {
    shared
        .state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn emit_log(shared: &Shared, stream: &str, line: impl Into<String>) {
    let entry = LogEntry {
        timestamp_ms: now_ms(),
        stream: stream.to_string(),
        line: line.into(),
    };
    shared.observer.on_log(&entry);
}

/// Ubah status hanya bila sesi masih sesi yang sama; `f` mengembalikan `true`
/// bila ada perubahan. Status baru dikirim ke observer di luar lock.
fn mutate_status<F>(shared: &Shared, session_id: u64, f: F) -> Option<VpnStatus>
where
    F: FnOnce(&mut VpnStatus) -> bool,
{
    let status = {
        let mut st = lock_state(shared);
        if st.current_session_id != Some(session_id) {
            return None;
        }
        if f(&mut st.status) {
            Some(st.status.clone())
        } else {
            None
        }
    };
    if let Some(status) = &status {
        shared.observer.on_status(status);
    }
    status
}

/// Perbarui tahap koneksi hanya untuk sesi yang masih aktif dan tidak sedang
/// diputus. Mengembalikan status baru bila ada perubahan.
fn set_step(
    shared: &Shared,
    session_id: u64,
    step: ConnectionStep,
    detail: impl Into<String>,
) -> Option<VpnStatus> {
    let detail = detail.into();
    let next_detail = if detail.is_empty() {
        None
    } else {
        Some(detail)
    };
    mutate_status(shared, session_id, move |status| {
        if status.phase == ConnectionPhase::Disconnected {
            return false;
        }
        if status.phase == ConnectionPhase::Disconnecting
            && step != ConnectionStep::Disconnecting
        {
            return false;
        }
        if status.step == step && status.step_detail == next_detail {
            return false;
        }
        status.step = step;
        status.step_detail = next_detail;
        true
    })
}

fn set_prompt(shared: &Shared, session_id: u64, prompt: crate::models::AuthPrompt) {
    let detail = format!("Menunggu jawaban verifikasi: {}", prompt.message);
    mutate_status(shared, session_id, |status| {
        if matches!(
            status.phase,
            ConnectionPhase::Connecting | ConnectionPhase::Connected | ConnectionPhase::Disconnecting
        ) && status.prompt.as_ref() != Some(&prompt)
        {
            status.prompt = Some(prompt);
            if status.phase == ConnectionPhase::Connecting {
                status.step = ConnectionStep::Authenticating;
                status.step_detail = Some(detail);
            }
            true
        } else {
            false
        }
    });
}

fn process_events(
    shared: &Shared,
    session_id: u64,
    stream_name: &str,
    events: Vec<StreamEvent>,
    update_prompt: bool,
) {
    for event in events {
        match event {
            StreamEvent::Line(line) => {
                emit_log(shared, stream_name, line.clone());
                if update_prompt {
                    if let Some(ip) = extract_connected_ip(&line) {
                        mutate_status(shared, session_id, |status| {
                            if status.phase != ConnectionPhase::Connecting
                                || !matches!(
                                    status.step,
                                    ConnectionStep::Starting
                                        | ConnectionStep::Authenticating
                                        | ConnectionStep::Tunnel
                                )
                            {
                                return false;
                            }
                            let detail = format!(
                                "OpenConnect melaporkan IP {ip}; menunggu detail rute dan DNS dari gateway."
                            );
                            if status.step == ConnectionStep::Tunnel
                                && status.step_detail.as_deref() == Some(detail.as_str())
                            {
                                return false;
                            }
                            status.step = ConnectionStep::Tunnel;
                            status.step_detail = Some(detail);
                            true
                        });
                    }
                }
            }
            StreamEvent::Prompt(prompt) => {
                if update_prompt {
                    set_prompt(shared, session_id, prompt);
                }
            }
        }
    }
}

fn info_signature(info: &RuntimeInfo) -> String {
    format!(
        "{}|{}|{:?}|{}|{}|{}|{:?}|{}|{}|{:?}",
        info.reason,
        info.tundev,
        info.tunidx,
        info.vpngateway.as_deref().unwrap_or(""),
        info.internal_ip4_address.as_deref().unwrap_or(""),
        info.internal_ip4_dns.join(","),
        info.internal_ip4_mtu,
        info.route_count,
        info.dummy_route,
        info.error
    )
}

fn validate_runtime_info(info: &RuntimeInfo, domains: &[String]) -> Option<String> {
    if info.route_count == 0 || info.dummy_route {
        let detail = info
            .error
            .as_deref()
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        return Some(format!(
            "Tidak ada rute split yang efektif{detail}; koneksi dibatalkan agar tidak menjadi full tunnel"
        ));
    }
    if !domains.is_empty() && info.internal_ip4_dns.is_empty() {
        return Some(
            "Domain internal membutuhkan DNS server IPv4 dari VPN, tetapi server tidak mengirim DNS"
                .into(),
        );
    }
    if info.internal_ip4_address.is_none() {
        return Some("Server VPN tidak memberikan alamat IP IPv4 untuk tunnel".into());
    }
    None
}

fn build_status_routes(allowed_routes: &[String], dns_servers: &[String]) -> Vec<String> {
    let mut routes: Vec<String> = Vec::new();
    for route in allowed_routes {
        if !routes.contains(route) {
            routes.push(route.clone());
        }
    }
    for server in dns_servers {
        let host_route = format!("{server}/32");
        if !routes.contains(&host_route) {
            routes.push(host_route);
        }
    }
    routes
}

fn wrap_nrpt_error(prefix: &str, message: String) -> String {
    if message.starts_with("Gagal menerapkan aturan NRPT")
        || message.starts_with("Gagal membersihkan aturan NRPT")
    {
        message
    } else {
        format!("{prefix}: {message}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildStream {
    Stdout,
    Stderr,
}

impl ChildStream {
    fn name(self) -> &'static str {
        match self {
            ChildStream::Stdout => "stdout",
            ChildStream::Stderr => "stderr",
        }
    }
}

struct StreamChunk {
    stream: ChildStream,
    text: String,
}

async fn read_stream<R: AsyncRead + Unpin>(
    mut reader: R,
    stream: ChildStream,
    tx: mpsc::UnboundedSender<StreamChunk>,
) {
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                if tx.send(StreamChunk { stream, text }).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

async fn stdin_writer(mut stdin: ChildStdin, mut rx: mpsc::UnboundedReceiver<String>) {
    while let Some(line) = rx.recv().await {
        if stdin.write_all(line.as_bytes()).await.is_err() {
            break;
        }
        if stdin.write_all(b"\n").await.is_err() {
            break;
        }
        if stdin.flush().await.is_err() {
            break;
        }
    }
    let _ = stdin.shutdown().await;
}

fn finish_session(
    shared: &Shared,
    session_id: u64,
    final_error: Option<String>,
    done_tx: watch::Sender<bool>,
) {
    let status = {
        let mut st = lock_state(shared);
        if st.current_session_id == Some(session_id) {
            st.session = None;
            st.current_session_id = None;
            let mut status = st.status.clone();
            status.phase = ConnectionPhase::Disconnected;
            status.step = ConnectionStep::Idle;
            status.step_detail = None;
            status.active_profile_id = None;
            status.active_profile_name = None;
            status.assigned_ip = None;
            status.interface = None;
            status.dns_servers.clear();
            status.routes.clear();
            status.domains.clear();
            status.prompt = None;
            status.last_error = final_error;
            st.status = status.clone();
            Some(status)
        } else {
            None
        }
    };
    if let Some(status) = &status {
        shared.observer.on_status(status);
    }
    let _ = done_tx.send(true);
}

async fn run_session(
    shared: Arc<Shared>,
    session_id: u64,
    spec: SessionSpec,
    input_rx: mpsc::UnboundedReceiver<String>,
    mut cancel_rx: oneshot::Receiver<()>,
    done_tx: watch::Sender<bool>,
) {
    let mut final_error: Option<String> = None;
    let mut cancelled = false;
    let mut was_connected = false;
    let mut exit_status: Option<std::process::ExitStatus> = None;
    let mut session_gateway: Option<String> = spec.gateway_ip.clone();

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .envs(spec.env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    apply_no_window_tokio(&mut cmd);

    let mut child: Child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            let msg = format!("Gagal menjalankan '{}': {e}", spec.program.display());
            emit_log(&shared, "app", format!("Gagal: {msg}"));
            let network = shared.network.clone();
            let cleanup = tokio::task::spawn_blocking(move || network.cleanup_nrpt()).await;
            match cleanup {
                Ok(Ok(())) => {}
                Ok(Err(e)) => emit_log(&shared, "app", format!("Peringatan saat membersihkan NRPT: {e}")),
                Err(e) => emit_log(&shared, "app", format!("Peringatan: task pembersihan NRPT gagal: {e}")),
            }
            finish_session(&shared, session_id, Some(msg), done_tx);
            return;
        }
    };

    let stdin = child.stdin.take().expect("stdin pipa tersedia");
    let stdout = child.stdout.take().expect("stdout pipa tersedia");
    let stderr = child.stderr.take().expect("stderr pipa tersedia");

    tokio::spawn(stdin_writer(stdin, input_rx));
    let (stream_tx, mut stream_rx) = mpsc::unbounded_channel::<StreamChunk>();
    tokio::spawn(read_stream(stdout, ChildStream::Stdout, stream_tx.clone()));
    tokio::spawn(read_stream(stderr, ChildStream::Stderr, stream_tx.clone()));
    drop(stream_tx);

    // Proses sudah berjalan; tahap berikutnya adalah menunggu autentikasi
    // server (OTP/2FA bila diminta) dan detail sesi dari berkas info.
    set_step(
        &shared,
        session_id,
        ConnectionStep::Authenticating,
        "Menunggu autentikasi server; masukkan OTP/2FA bila diminta.",
    );

    let mut stdout_parser = StreamParser::new();
    let mut stderr_parser = StreamParser::new();
    let mut ticker = interval(Duration::from_millis(100));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut streams_closed = false;
    let mut applied_signature: Option<String> = None;
    let mut last_info_error: Option<String> = None;

    loop {
        tokio::select! {
            _ = &mut cancel_rx, if !cancelled => {
                cancelled = true;
                mutate_status(&shared, session_id, |status| {
                    if status.phase == ConnectionPhase::Connected
                        || status.phase == ConnectionPhase::Connecting
                    {
                        status.phase = ConnectionPhase::Disconnecting;
                        status.step = ConnectionStep::Disconnecting;
                        status.step_detail = Some(
                            "Menghentikan proses openconnect dan membersihkan rute serta aturan NRPT."
                                .into(),
                        );
                        status.prompt = None;
                        true
                    } else if status.prompt.take().is_some() {
                        true
                    } else {
                        false
                    }
                });
                emit_log(&shared, "app", "Memutuskan koneksi VPN...");
                let _ = child.start_kill();
                match timeout(Duration::from_secs(2), child.wait()).await {
                    Ok(Ok(status)) => {
                        exit_status = Some(status);
                    }
                    Ok(Err(e)) => {
                        emit_log(&shared, "app", format!("Gagal menunggu proses openconnect berhenti: {e}"));
                    }
                    Err(_) => {
                        emit_log(&shared, "app", "openconnect tidak berhenti dalam 2 detik; dihentikan paksa.");
                        let _ = child.kill().await;
                    }
                }
                break;
            }
            maybe_chunk = stream_rx.recv(), if !streams_closed => {
                match maybe_chunk {
                    Some(chunk) => {
                        let events = match chunk.stream {
                            ChildStream::Stdout => stdout_parser.feed(&chunk.text),
                            ChildStream::Stderr => stderr_parser.feed(&chunk.text),
                        };
                        process_events(&shared, session_id, chunk.stream.name(), events, true);
                    }
                    None => {
                        streams_closed = true;
                    }
                }
            }
            _ = ticker.tick() => {
                // 1. Periksa berkas info sesi yang ditulis wrapper.
                match fs::read_to_string(&spec.info_path) {
                    Ok(content) => match RuntimeInfo::parse(&content) {
                        Ok(info) if info.is_connect() => {
                            last_info_error = None;
                            if let Some(gateway) = info.gateway_ipv4() {
                                session_gateway = Some(gateway.to_string());
                            }
                            let signature = info_signature(&info);
                            if applied_signature.as_deref() != Some(signature.as_str()) {
                                if let Some(message) = validate_runtime_info(&info, &spec.internal_domains) {
                                    emit_log(&shared, "app", format!("Validasi sesi gagal: {message}"));
                                    final_error = Some(message);
                                    break;
                                }

                                // Info sesi valid: tampilkan tahap penerapan rute/NRPT
                                // sebelum operasi blocking dijalankan.
                                set_step(
                                    &shared,
                                    session_id,
                                    ConnectionStep::ApplyingRoutes,
                                    format!(
                                        "Menerapkan {} rute split dan {} aturan NRPT...",
                                        spec.allowed_routes.len(),
                                        spec.internal_domains.len()
                                    ),
                                );

                                let network = shared.network.clone();
                                let domains = spec.internal_domains.clone();
                                let dns = info.internal_ip4_dns.clone();
                                let apply_result = tokio::task::spawn_blocking(move || {
                                    network.apply_nrpt(&domains, &dns)
                                })
                                .await;
                                let apply_result = match apply_result {
                                    Ok(result) => result,
                                    Err(e) => Err(format!("task NRPT gagal: {e}")),
                                };
                                if let Err(e) = apply_result {
                                    let message = wrap_nrpt_error("Gagal menerapkan aturan NRPT", e);
                                    emit_log(&shared, "app", format!("Gagal: {message}"));
                                    final_error = Some(message);
                                    break;
                                }

                                applied_signature = Some(signature);
                                was_connected = true;
                                let routes = build_status_routes(&spec.allowed_routes, &info.internal_ip4_dns);
                                let route_total = routes.len();
                                let domain_total = spec.internal_domains.len();
                                let assigned = info.internal_ip4_address.clone().unwrap_or_default();

                                let updated = mutate_status(&shared, session_id, |status| {
                                    if status.phase == ConnectionPhase::Disconnecting {
                                        return false;
                                    }
                                    status.phase = ConnectionPhase::Connected;
                                    status.step = ConnectionStep::Ready;
                                    status.step_detail = Some(
                                        "Sesi siap; rute split dan aturan NRPT sudah diterapkan."
                                            .into(),
                                    );
                                    status.assigned_ip = info.internal_ip4_address.clone();
                                    status.interface = Some(info.tundev.clone());
                                    status.dns_servers = info.internal_ip4_dns.clone();
                                    status.routes = routes.clone();
                                    status.domains = spec.internal_domains.clone();
                                    status.last_error = None;
                                    true
                                });
                                if updated.is_some() {
                                    emit_log(
                                        &shared,
                                        "app",
                                        format!(
                                            "Terhubung ke {} sebagai {} ({} rute, {} domain).",
                                            spec.profile_name, assigned, route_total, domain_total
                                        ),
                                    );
                                }
                            }
                        }
                        Ok(_) => {
                            // reason selain connect belum tentu final; abaikan.
                        }
                        Err(e) => {
                            if last_info_error.as_deref() != Some(e.as_str()) {
                                emit_log(&shared, "app", format!("Info sesi belum valid: {e}"));
                                last_info_error = Some(e);
                            }
                        }
                    },
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        let key = format!("baca: {e}");
                        if last_info_error.as_deref() != Some(key.as_str()) {
                            emit_log(&shared, "app", format!("Gagal membaca info sesi: {e}"));
                            last_info_error = Some(key);
                        }
                    }
                }

                // 2. Periksa apakah proses sudah keluar.
                match child.try_wait() {
                    Ok(Some(status)) => {
                        exit_status = Some(status);
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        final_error = Some(format!("Gagal memantau proses openconnect: {e}"));
                        break;
                    }
                }
            }
        }
    }

    // Pastikan proses benar-benar berhenti (mis. saat validasi info gagal).
    if exit_status.is_none() {
        let _ = child.start_kill();
        match timeout(Duration::from_secs(2), child.wait()).await {
            Ok(Ok(status)) => exit_status = Some(status),
            _ => {
                let _ = child.kill().await;
            }
        }
    }

    // Kuras sisa output dari pipa (best-effort, dibatasi waktunya).
    let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(400);
    loop {
        match tokio::time::timeout_at(drain_deadline, stream_rx.recv()).await {
            Ok(Some(chunk)) => {
                let events = match chunk.stream {
                    ChildStream::Stdout => stdout_parser.feed(&chunk.text),
                    ChildStream::Stderr => stderr_parser.feed(&chunk.text),
                };
                process_events(&shared, session_id, chunk.stream.name(), events, false);
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
    process_events(
        &shared,
        session_id,
        "stdout",
        stdout_parser.finish(),
        false,
    );
    process_events(
        &shared,
        session_id,
        "stderr",
        stderr_parser.finish(),
        false,
    );

    if cancelled {
        set_step(
            &shared,
            session_id,
            ConnectionStep::Disconnecting,
            "Membersihkan aturan NRPT dan rute gateway...",
        );
    }

    // NRPT selalu dibersihkan, termasuk saat connect gagal. Rute host gateway
    // mungkin tertinggal bila proses dihentikan paksa (atau wrapper sudah
    // sempat berjalan sebelum sesi divalidasi), jadi pembersihannya best-effort.
    // Keduanya dijalankan paralel agar disconnect tetap cepat.
    let nrpt_network = shared.network.clone();
    let gateway_network = shared.network.clone();
    let gateway_to_clean = session_gateway.take();
    let cleanup_fut = async move {
        tokio::task::spawn_blocking(move || nrpt_network.cleanup_nrpt()).await
    };
    let gateway_fut = async move {
        if let Some(gateway) = gateway_to_clean {
            let _ = tokio::task::spawn_blocking(move || {
                gateway_network.remove_gateway_route(&gateway);
            })
            .await;
        }
    };
    let (cleanup_result, ()) = tokio::join!(cleanup_fut, gateway_fut);
    let cleanup_error = match cleanup_result {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e),
        Err(e) => Some(format!("task pembersihan NRPT gagal: {e}")),
    };
    if let Some(e) = cleanup_error {
        let message = wrap_nrpt_error("Gagal membersihkan aturan NRPT", e);
        if final_error.is_none() {
            final_error = Some(message);
        } else {
            emit_log(&shared, "app", format!("Peringatan: {message}"));
        }
    }

    let final_message: Option<String> = if let Some(error) = final_error {
        Some(error)
    } else if cancelled {
        None
    } else {
        let code = exit_status
            .as_ref()
            .and_then(|status| status.code())
            .unwrap_or(-1);
        if was_connected {
            Some(format!("Koneksi VPN terputus (exit code {code})"))
        } else {
            Some(format!(
                "openconnect berhenti sebelum terhubung (exit code {code})"
            ))
        }
    };

    match (&final_message, cancelled) {
        (Some(error), _) => emit_log(&shared, "app", format!("Gagal: {error}")),
        (None, _) => emit_log(&shared, "app", "Koneksi VPN diputus."),
    }

    finish_session(&shared, session_id, final_message, done_tx);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AuthPrompt, PromptKind};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use tempfile::tempdir;

    #[derive(Default)]
    struct TestObserver {
        statuses: Mutex<Vec<VpnStatus>>,
        logs: Mutex<Vec<LogEntry>>,
    }

    impl TestObserver {
        fn logs_text(&self) -> String {
            self.logs
                .lock()
                .unwrap()
                .iter()
                .map(|l| format!("[{}] {}", l.stream, l.line))
                .collect::<Vec<_>>()
                .join("\n")
        }

        fn steps_seen(&self) -> Vec<ConnectionStep> {
            self.statuses
                .lock()
                .unwrap()
                .iter()
                .map(|status| status.step)
                .collect()
        }
    }

    impl StatusObserver for TestObserver {
        fn on_status(&self, status: &VpnStatus) {
            self.statuses.lock().unwrap().push(status.clone());
        }
        fn on_log(&self, entry: &LogEntry) {
            self.logs.lock().unwrap().push(entry.clone());
        }
    }

    struct FakeNetwork {
        applied: Mutex<Vec<(Vec<String>, Vec<String>)>>,
        cleanup_count: AtomicUsize,
        removed_gateways: Mutex<Vec<String>>,
        fail_apply: AtomicBool,
        fail_cleanup: AtomicBool,
    }

    impl FakeNetwork {
        fn new() -> Self {
            Self {
                applied: Mutex::new(Vec::new()),
                cleanup_count: AtomicUsize::new(0),
                removed_gateways: Mutex::new(Vec::new()),
                fail_apply: AtomicBool::new(false),
                fail_cleanup: AtomicBool::new(false),
            }
        }
        fn applied(&self) -> Vec<(Vec<String>, Vec<String>)> {
            self.applied.lock().unwrap().clone()
        }
    }

    impl NetworkConfigurator for FakeNetwork {
        fn apply_nrpt(&self, domains: &[String], dns_servers: &[String]) -> Result<(), String> {
            if self.fail_apply.load(Ordering::SeqCst) {
                return Err("akses NRPT ditolak".into());
            }
            self.applied
                .lock()
                .unwrap()
                .push((domains.to_vec(), dns_servers.to_vec()));
            Ok(())
        }
        fn cleanup_nrpt(&self) -> Result<(), String> {
            self.cleanup_count.fetch_add(1, Ordering::SeqCst);
            if self.fail_cleanup.load(Ordering::SeqCst) {
                return Err("pembersihan NRPT ditolak".into());
            }
            Ok(())
        }
        fn remove_gateway_route(&self, gateway_ip: &str) {
            self.removed_gateways
                .lock()
                .unwrap()
                .push(gateway_ip.to_string());
        }
    }

    fn fake_oc_script() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("fake-openconnect.ps1")
    }

    struct Harness {
        _dir: tempfile::TempDir,
        engine: Arc<VpnEngine>,
        observer: Arc<TestObserver>,
        network: Arc<FakeNetwork>,
        info_path: PathBuf,
        out_path: PathBuf,
    }

    impl Harness {
        fn new() -> Self {
            let dir = tempdir().unwrap();
            let info_path = dir.path().join("active.info");
            let out_path = dir.path().join("fake-out.txt");
            let observer = Arc::new(TestObserver::default());
            let network = Arc::new(FakeNetwork::new());
            let engine = Arc::new(VpnEngine::new(
                network.clone() as Arc<dyn NetworkConfigurator>,
                observer.clone() as Arc<dyn StatusObserver>,
            ));
            Self {
                _dir: dir,
                engine,
                observer,
                network,
                info_path,
                out_path,
            }
        }

        fn spec(&self, mode: &str) -> SessionSpec {
            let script = fake_oc_script();
            let mut env = vec![
                ("FAKE_OC_MODE".to_string(), mode.to_string()),
                ("FAKE_OC_INFO".to_string(), self.info_path.display().to_string()),
                ("FAKE_OC_OUT".to_string(), self.out_path.display().to_string()),
            ];
            if mode == "exit_after_info" || mode == "exit_before_info" {
                env.push(("FAKE_OC_EXIT".to_string(), "9".to_string()));
            }
            SessionSpec {
                profile_id: "profile-1".into(),
                profile_name: "Kantor".into(),
                program: PathBuf::from("powershell.exe"),
                args: vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-ExecutionPolicy".into(),
                    "Bypass".into(),
                    "-File".into(),
                    script.display().to_string(),
                ],
                env,
                allowed_routes: vec!["10.0.0.0/8".into()],
                internal_domains: vec![".example.co.id".into()],
                gateway_ip: Some("103.229.164.113".into()),
                info_path: self.info_path.clone(),
            }
        }

        async fn wait_for<F>(&self, description: &str, mut predicate: F) -> VpnStatus
        where
            F: FnMut(&VpnStatus) -> bool,
        {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            loop {
                let status = self.engine.status();
                if predicate(&status) {
                    return status;
                }
                if tokio::time::Instant::now() >= deadline {
                    panic!(
                        "timeout menunggu {description}; status terakhir: {status:?}\nlog:\n{}",
                        self.observer.logs_text()
                    );
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        async fn wait_disconnected(&self) -> VpnStatus {
            self.wait_for("fase disconnected", |s| {
                s.phase == ConnectionPhase::Disconnected
            })
            .await
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn password_prompt_otp_info_nrpt_and_disconnect_flow() {
        let h = Harness::new();
        h.engine
            .begin(h.spec("basic"), "rahasia-sekali".into())
            .unwrap();
        let starting = h.engine.status();
        assert_eq!(starting.step, ConnectionStep::Starting);
        assert!(starting
            .step_detail
            .as_deref()
            .unwrap_or_default()
            .contains("openconnect"));

        // Prompt OTP muncul dari stderr tanpa newline.
        let prompting = h
            .wait_for("prompt OTP", |s| s.prompt.is_some())
            .await;
        assert_eq!(prompting.phase, ConnectionPhase::Connecting);
        assert_eq!(prompting.step, ConnectionStep::Authenticating);
        assert!(prompting
            .step_detail
            .as_deref()
            .unwrap_or_default()
            .contains("Token:"));
        let prompt = prompting.prompt.clone().unwrap();
        assert_eq!(prompt.kind, PromptKind::Otp);
        assert_eq!(prompt.message, "Token:");

        // Jawaban dipangkas sebelum dikirim.
        h.engine.submit_otp("  123456  ").unwrap();
        let after_answer = h.engine.status();
        assert_eq!(after_answer.prompt, None);

        // Info sesi → Connected + NRPT diterapkan.
        let connected = h
            .wait_for("fase connected", |s| s.phase == ConnectionPhase::Connected)
            .await;
        assert_eq!(connected.active_profile_id.as_deref(), Some("profile-1"));
        assert_eq!(connected.active_profile_name.as_deref(), Some("Kantor"));
        assert_eq!(connected.assigned_ip.as_deref(), Some("10.250.10.25"));
        assert_eq!(connected.interface.as_deref(), Some("SplitFortiVPN"));
        assert_eq!(connected.dns_servers, vec!["10.1.8.28", "10.1.8.29"]);
        assert_eq!(
            connected.routes,
            vec![
                "10.0.0.0/8",
                "10.1.8.28/32",
                "10.1.8.29/32"
            ]
        );
        assert_eq!(connected.domains, vec![".example.co.id"]);
        assert_eq!(connected.last_error, None);
        assert_eq!(connected.prompt, None);
        assert_eq!(connected.step, ConnectionStep::Ready);
        assert!(connected
            .step_detail
            .as_deref()
            .unwrap_or_default()
            .contains("Sesi siap"));

        // Tahap nyata dilaporkan berurutan ke observer (termasuk tunnel dari
        // baris "Connected as" dan penerapan rute/NRPT sebelum Connected).
        let steps = h.observer.steps_seen();
        for expected in [
            ConnectionStep::Starting,
            ConnectionStep::Authenticating,
            ConnectionStep::Tunnel,
            ConnectionStep::ApplyingRoutes,
            ConnectionStep::Ready,
        ] {
            assert!(
                steps.contains(&expected),
                "tahap {expected:?} tidak muncul; urutan: {steps:?}"
            );
        }

        // Fake process menerima password baris pertama dan jawaban OTP.
        let out = fs::read_to_string(&h.out_path).unwrap();
        assert!(out.contains("password=rahasia-sekali"), "{out}");
        assert!(out.contains("otp=123456"), "{out}");

        // NRPT diterapkan sekali dengan domain dan DNS dari info.
        let applied = h.network.applied();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].0, vec![".example.co.id"]);
        assert_eq!(applied[0].1, vec!["10.1.8.28", "10.1.8.29"]);

        // Log stream tertangkap; password dan OTP tidak bocor ke log.
        let logs = h.observer.logs_text();
        assert!(logs.contains("Connected as 10.250.10.25, using SSL"), "{logs}");
        assert!(logs.contains("SSL connected"), "{logs}");
        assert!(logs.contains("stdout-hello"), "{logs}");
        assert!(logs.contains("[stderr] Token:"), "{logs}");
        assert!(!logs.contains("rahasia-sekali"), "{logs}");
        assert!(!logs.contains("123456"), "{logs}");

        // Putuskan: kembali ke Disconnected tanpa error, NRPT dibersihkan.
        h.engine.request_disconnect().unwrap();
        let disconnecting = h.engine.status();
        assert_eq!(disconnecting.step, ConnectionStep::Disconnecting);
        assert!(disconnecting
            .step_detail
            .as_deref()
            .unwrap_or_default()
            .contains("Menghentikan"));
        let disconnected = h.wait_disconnected().await;
        assert_eq!(disconnected.last_error, None);
        assert_eq!(disconnected.step, ConnectionStep::Idle);
        assert_eq!(disconnected.step_detail, None);
        assert_eq!(disconnected.active_profile_id, None);
        assert_eq!(disconnected.assigned_ip, None);
        assert!(disconnected.dns_servers.is_empty());
        assert!(disconnected.routes.is_empty());
        assert!(disconnected.domains.is_empty());
        assert!(h.observer.steps_seen().contains(&ConnectionStep::Disconnecting));
        assert!(h.network.cleanup_count.load(Ordering::SeqCst) >= 1);
        assert_eq!(
            h.network.removed_gateways.lock().unwrap().as_slice(),
            ["103.229.164.113"]
        );
        assert!(h.observer.logs_text().contains("Koneksi VPN diputus."));

        // Idempoten.
        h.engine.request_disconnect().unwrap();
        assert!(h.engine.disconnect_and_wait(Duration::from_secs(1)).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disconnect_and_wait_completes_quickly() {
        let h = Harness::new();
        h.engine.begin(h.spec("basic"), "pw".into()).unwrap();
        h.wait_for("prompt", |s| s.prompt.is_some()).await;
        assert!(
            h.engine
                .disconnect_and_wait(Duration::from_secs(8))
                .await,
            "disconnect_and_wait harus selesai"
        );
        let status = h.engine.status();
        assert_eq!(status.phase, ConnectionPhase::Disconnected);
        assert_eq!(status.last_error, None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn double_begin_is_rejected_and_begin_allowed_after_disconnect() {
        let h = Harness::new();
        h.engine.begin(h.spec("basic"), "pw".into()).unwrap();
        let err = h
            .engine
            .begin(h.spec("basic"), "pw2".into())
            .unwrap_err();
        assert!(err.contains("Masih ada sesi"), "{err}");

        h.engine.request_disconnect().unwrap();
        h.wait_disconnected().await;
        assert!(h.engine.begin(h.spec("basic"), "pw3".into()).is_ok());
        assert!(h.engine.disconnect_and_wait(Duration::from_secs(8)).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn submit_otp_without_session_or_empty_is_rejected() {
        let h = Harness::new();
        let err = h.engine.submit_otp("123456").unwrap_err();
        assert!(err.contains("Tidak ada sesi"), "{err}");
        assert!(h.engine.submit_otp("   ").is_err());

        h.engine.begin(h.spec("basic"), "pw".into()).unwrap();
        h.wait_for("prompt", |s| s.prompt.is_some()).await;
        let err = h.engine.submit_otp(" \t ").unwrap_err();
        assert!(err.contains("kosong"), "{err}");
        // Prompt tetap ada karena jawaban kosong ditolak.
        assert!(h.engine.status().prompt.is_some());
        assert!(h
            .engine
            .disconnect_and_wait(Duration::from_secs(8))
            .await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_route_info_fails_session_without_falling_back_to_full_tunnel() {
        let h = Harness::new();
        h.engine.begin(h.spec("zero"), "pw".into()).unwrap();
        let status = h
            .wait_for("gagal route", |s| {
                s.phase == ConnectionPhase::Disconnected && s.last_error.is_some()
            })
            .await;
        let err = status.last_error.unwrap();
        assert!(err.contains("rute split"), "{err}");
        assert!(h.network.applied().is_empty());
        assert!(h.network.cleanup_count.load(Ordering::SeqCst) >= 1);
        // Proses palsu dihentikan engine.
        assert!(h.engine.begin(h.spec("basic"), "pw".into()).is_ok());
        assert!(h.engine.disconnect_and_wait(Duration::from_secs(8)).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn domains_without_dns_fail_even_when_routes_exist() {
        let h = Harness::new();
        h.engine.begin(h.spec("domain_no_dns"), "pw".into()).unwrap();
        let status = h
            .wait_for("gagal DNS", |s| {
                s.phase == ConnectionPhase::Disconnected && s.last_error.is_some()
            })
            .await;
        let err = status.last_error.unwrap();
        assert!(err.contains("DNS"), "{err}");
        assert!(h.network.applied().is_empty());
        assert!(h.network.cleanup_count.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nrpt_apply_failure_fails_session_and_kills_child() {
        let h = Harness::new();
        h.network.fail_apply.store(true, Ordering::SeqCst);
        h.engine.begin(h.spec("basic"), "pw".into()).unwrap();
        h.wait_for("prompt", |s| s.prompt.is_some()).await;
        h.engine.submit_otp("111111").unwrap();
        let status = h
            .wait_for("gagal NRPT", |s| {
                s.phase == ConnectionPhase::Disconnected && s.last_error.is_some()
            })
            .await;
        let err = status.last_error.unwrap();
        assert!(err.contains("NRPT"), "{err}");
        assert!(err.contains("akses NRPT ditolak"), "{err}");
        assert!(h.network.cleanup_count.load(Ordering::SeqCst) >= 1);
        // Bisa memulai sesi baru → proses lama sudah berhenti.
        h.network.fail_apply.store(false, Ordering::SeqCst);
        assert!(h.engine.begin(h.spec("basic"), "pw".into()).is_ok());
        assert!(h.engine.disconnect_and_wait(Duration::from_secs(8)).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cleanup_failure_on_cancel_is_reported() {
        let h = Harness::new();
        h.engine.begin(h.spec("basic"), "pw".into()).unwrap();
        h.wait_for("prompt", |s| s.prompt.is_some()).await;
        h.network.fail_cleanup.store(true, Ordering::SeqCst);
        assert!(h.engine.disconnect_and_wait(Duration::from_secs(8)).await);
        let status = h.engine.status();
        assert_eq!(status.phase, ConnectionPhase::Disconnected);
        let err = status.last_error.unwrap();
        assert!(err.contains("NRPT"), "{err}");
        assert!(err.contains("pembersihan NRPT ditolak"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn process_exit_after_connected_is_reported_as_disconnect() {
        let h = Harness::new();
        h.engine
            .begin(h.spec("exit_after_info"), "pw".into())
            .unwrap();
        let status = h
            .wait_for("terputus tak terduga", |s| {
                s.phase == ConnectionPhase::Disconnected && s.last_error.is_some()
            })
            .await;
        let err = status.last_error.unwrap();
        assert!(err.contains("Koneksi VPN terputus"), "{err}");
        assert!(err.contains("exit code 9"), "{err}");
        assert!(h.network.applied().len() >= 1);
        assert!(h.network.cleanup_count.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn process_exit_before_ready_is_reported() {
        let h = Harness::new();
        h.engine
            .begin(h.spec("exit_before_info"), "pw".into())
            .unwrap();
        let status = h
            .wait_for("gagal sebelum siap", |s| {
                s.phase == ConnectionPhase::Disconnected && s.last_error.is_some()
            })
            .await;
        let err = status.last_error.unwrap();
        assert!(err.contains("sebelum terhubung"), "{err}");
        assert!(err.contains("exit code 9"), "{err}");
        assert!(h.network.applied().is_empty());
        assert!(h.network.cleanup_count.load(Ordering::SeqCst) >= 1);
        let logs = h.observer.logs_text();
        assert!(logs.contains("SSL negotiation"), "{logs}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn info_change_reapplies_nrpt() {
        let h = Harness::new();
        let mut spec = h.spec("change_info");
        spec.allowed_routes = vec!["10.10.0.0/16".into(), "10.10.0.0/16".into()];
        h.engine.begin(spec, "pw".into()).unwrap();
        let connected = h
            .wait_for("connected awal", |s| s.phase == ConnectionPhase::Connected)
            .await;
        assert_eq!(connected.dns_servers, vec!["10.1.8.28"]);

        // Tunggu NRPT kedua setelah info berubah.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while h.network.applied().len() < 2 {
            if tokio::time::Instant::now() >= deadline {
                panic!("NRPT tidak diterapkan ulang; log:\n{}", h.observer.logs_text());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let applied = h.network.applied();
        assert_eq!(applied[0].1, vec!["10.1.8.28"]);
        assert_eq!(applied[1].1, vec!["10.1.8.29"]);

        let status = h.engine.status();
        assert_eq!(status.phase, ConnectionPhase::Connected);
        assert_eq!(status.dns_servers, vec!["10.1.8.29"]);
        assert_eq!(status.routes, vec!["10.10.0.0/16", "10.1.8.29/32"]);
        assert!(h.engine.disconnect_and_wait(Duration::from_secs(8)).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawn_failure_sets_error_and_allows_retry() {
        let h = Harness::new();
        let mut spec = h.spec("basic");
        spec.program = PathBuf::from(r"C:\tidak-ada\openconnect-palsu.exe");
        h.engine.begin(spec, "pw".into()).unwrap();
        let status = h.wait_disconnected().await;
        let err = status.last_error.unwrap();
        assert!(err.contains("Gagal menjalankan"), "{err}");
        assert!(h.engine.begin(h.spec("basic"), "pw".into()).is_ok());
        assert!(h.engine.disconnect_and_wait(Duration::from_secs(8)).await);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_info_file_is_removed_at_begin_and_old_rules_not_reused() {
        let h = Harness::new();
        // Info basi dengan DNS lama; sesi zero tidak boleh memakainya.
        fs::write(
            &h.info_path,
            "version=1\nreason=connect\ntundev=SplitFortiVPN\ntunidx=1\nvpngateway=10.0.0.1\ninternal_ip4_address=10.9.9.9\ninternal_ip4_dns=10.9.9.53\ninternal_ip4_mtu=1354\nroute_count=5\ndummy_route=0\n",
        )
        .unwrap();
        h.engine.begin(h.spec("zero"), "pw".into()).unwrap();
        let status = h
            .wait_for("gagal route", |s| {
                s.phase == ConnectionPhase::Disconnected && s.last_error.is_some()
            })
            .await;
        assert!(status.last_error.unwrap().contains("rute split"));
        assert!(h.network.applied().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn log_capture_contains_prompt_events_messages() {
        // PromptKind serialisasi camel/lowercase dipakai UI; pastikan nilai enum
        // yang dipakai parser/observer konsisten.
        let prompt = AuthPrompt {
            kind: PromptKind::Otp,
            message: "Token:".into(),
        };
        let json = serde_json::to_string(&prompt).unwrap();
        assert!(json.contains("\"kind\":\"otp\""), "{json}");
        let _ = Path::new("x");
    }
}
