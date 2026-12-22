/* ==========================================================================
   SplitForti — logika antarmuka pengguna
   Tidak memakai build step: cukup HTML/CSS/JS statis dengan global Tauri.
   Semua data dari backend dirender lewat textContent / createTextNode.
   ========================================================================== */

(function () {
  'use strict';

  const MAX_LOGS = 1000;

  const TERMINAL_STREAMS = ['app', 'stdout', 'stderr'];

  const PHASE_LABEL = {
    disconnected: 'Terputus',
    connecting: 'Menghubungkan…',
    connected: 'Terhubung',
    disconnecting: 'Memutuskan…',
  };

  // Keterangan langkah koneksi; urutannya sama dengan daftar di index.html
  // (langkah 0 "Menyiapkan koneksi" selesai saat perintah connect diterima).
  const CONNECT_STEP_META = {
    starting: {
      label: 'Menjalankan OpenConnect',
      hint: 'Menjalankan proses openconnect dan menyiapkan kanal sesi.',
    },
    authenticating: {
      label: 'Autentikasi & verifikasi',
      hint: 'Menunggu autentikasi server; OTP/2FA diminta bila diperlukan.',
    },
    tunnel: {
      label: 'Membentuk terowongan',
      hint: 'OpenConnect terhubung; menunggu detail rute dan DNS dari gateway.',
    },
    applying_routes: {
      label: 'Menerapkan rute & DNS',
      hint: 'Memasang rute split dan aturan NRPT.',
    },
    ready: {
      label: 'Sesi siap',
      hint: 'Rute split dan aturan NRPT sudah aktif.',
    },
  };
  const CONNECT_STEP_ORDER = ['starting', 'authenticating', 'tunnel', 'applying_routes', 'ready'];
  const CONNECT_STEP_TOTAL = 6;
  const CONNECT_IDLE_LABEL = 'Hubungkan';
  const CONNECT_PREFLIGHT_TEXT =
    'Langkah 1/6 - Menyiapkan koneksi: memvalidasi profil, allowlist, kredensial, dan berkas rute...';

  const UPDATE_PHASE_LABEL = {
    downloading: 'Mengunduh pembaruan...',
    verifying: 'Memverifikasi tanda tangan...',
    installing: 'Menyiapkan pemasangan...',
    restarting: 'Menjalankan ulang aplikasi...',
  };

  const PROTOCOL_LABEL = {
    fortinet: 'Fortinet',
    anyconnect: 'AnyConnect',
    nc: 'Juniper NC',
    gp: 'GlobalProtect',
    pulse: 'Pulse Secure',
    f5: 'F5 BIG-IP',
    array: 'Array Networks',
  };

  const FORMAT_LABEL = {
    'openfortivpn-config': 'OpenFortiVPN · berkas konfigurasi',
    'openfortivpn-cli': 'OpenFortiVPN · perintah CLI',
    'openconnect-config': 'OpenConnect · berkas konfigurasi',
    'openconnect-cli': 'OpenConnect · perintah CLI',
    'forticlient-xml': 'FortiClient · ekspor XML',
  };

  const tauri = window.__TAURI__ || null;

  /* ------------------------------------------------------------------ state */

  const state = {
    ready: false,
    profiles: [],
    status: null,
    logs: [],
    appInfo: null,
    allowlist: { routes: [], domains: [], errors: [] },
    activeTab: 'dashboard',
    selectedProfileId: '',
    editorOpen: false,
    editorId: null,
    editorSaving: false,
    logFilter: 'all',
    logAutoScroll: true,
    unreadLogs: false,
    importPreview: null,
    importPreviewKey: null,
    importConnection: null,
    importSaving: false,
    connectTargetId: null,
    connectBusy: false,
    promptKey: null,
    promptBusy: false,
    lastShownError: null,
    lastWarningsKey: null,
    elevationPromptShown: false,
    update: {
      checking: false,
      installing: false,
      restartScheduled: false,
      info: null,
      error: null,
      progress: null,
    },
  };

  let pendingStatus = null;
  const pendingLogs = [];
  let confirmAction = null;
  let allowlistTimer = null;

  /* ---------------------------------------------------------------- helpers */

  function errMessage(err) {
    if (typeof err === 'string') return err;
    if (err && typeof err === 'object') {
      if (typeof err.message === 'string') return err.message;
      try {
        return JSON.stringify(err);
      } catch (_e) {
        return String(err);
      }
    }
    return String(err == null ? 'Kesalahan tidak diketahui' : err);
  }

  async function invoke(command, args) {
    if (!tauri || !tauri.core || typeof tauri.core.invoke !== 'function') {
      throw new Error('Jembatan Tauri tidak tersedia. Jalankan aplikasi melalui SplitForti.');
    }
    return tauri.core.invoke(command, args || {});
  }

  function appendChildren(node, children) {
    const list = Array.isArray(children) ? children : [children];
    for (const child of list) {
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        appendChildren(node, child);
      } else if (child instanceof Node) {
        node.appendChild(child);
      } else {
        node.appendChild(document.createTextNode(String(child)));
      }
    }
  }

  function el(tag, props, children) {
    const node = document.createElement(tag);
    const attrs = props || {};
    for (const key of Object.keys(attrs)) {
      const value = attrs[key];
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = value;
      else if (key === 'value') node.value = value;
      else if (key === 'checked') node.checked = Boolean(value);
      else if (key === 'dataset') Object.assign(node.dataset, value);
      else if (key.startsWith('on') && typeof value === 'function') {
        node.addEventListener(key.slice(2).toLowerCase(), value);
      } else if (value === true) {
        node.setAttribute(key, '');
      } else {
        node.setAttribute(key, String(value));
      }
    }
    if (children !== undefined && children !== null) appendChildren(node, children);
    return node;
  }

  function $(id) {
    return document.getElementById(id);
  }

  function pad2(value, width) {
    return String(value).padStart(width || 2, '0');
  }

  function formatTime(ms) {
    const date = new Date(Number(ms) || 0);
    return (
      pad2(date.getHours()) +
      ':' +
      pad2(date.getMinutes()) +
      ':' +
      pad2(date.getSeconds()) +
      '.' +
      pad2(date.getMilliseconds(), 3)
    );
  }

  function phaseLabel(phase) {
    return PHASE_LABEL[phase] || phase || 'Terputus';
  }

  function protocolLabel(protocol) {
    return PROTOCOL_LABEL[protocol] || protocol || '—';
  }

  function formatLabel(format) {
    return FORMAT_LABEL[format] || format || 'Tidak diketahui';
  }

  function shortOpenconnectVersion(version) {
    const match = /v?(\d+\.\d+(?:\.\d+)?)/.exec(String(version));
    return match ? 'v' + match[1] : String(version).slice(0, 28);
  }

  function kvPair(key, value) {
    return [el('dt', { text: key }), el('dd', { text: value == null || value === '' ? '—' : String(value) })];
  }

  function appendKv(dl, key, value) {
    dl.appendChild(el('dt', { text: key }));
    if (value instanceof Node) dl.appendChild(el('dd', {}, [value]));
    else dl.appendChild(el('dd', { text: value == null || value === '' ? '—' : String(value) }));
  }

  function metaPair(label, value) {
    return el('span', {}, [el('span', { class: 'meta-key', text: label + ': ' }), document.createTextNode(value)]);
  }

  function renderChipList(container, items, chipClass, emptyText) {
    const list = Array.isArray(items) ? items : [];
    if (list.length === 0) {
      container.replaceChildren(el('span', { class: 'chip-empty', text: emptyText || 'Belum ada data.' }));
      return;
    }
    container.replaceChildren(
      ...list.map((value) => el('span', { class: 'chip ' + chipClass, text: String(value) })),
    );
  }

  function normalizeAllowlist(value) {
    return {
      routes: Array.isArray(value && value.routes) ? value.routes : [],
      domains: Array.isArray(value && value.domains) ? value.domains : [],
      errors: Array.isArray(value && value.errors) ? value.errors : [],
    };
  }

  function allowlistToText(allowlist) {
    const allow = normalizeAllowlist(allowlist);
    return allow.routes.concat(allow.domains).join('\n');
  }

  /* ----------------------------------------------------------------- toasts */

  function dismissToast(node) {
    if (!node || !node.isConnected) return;
    window.clearTimeout(Number(node.dataset.timer || 0));
    node.classList.add('is-leaving');
    window.setTimeout(() => node.remove(), 190);
  }

  function toast(type, message, timeoutMs) {
    const container = $('toast-container');
    if (!container) return;
    const text = String(message == null ? '' : message);
    if (!text) return;
    const kind = ['success', 'error', 'warning', 'info'].includes(type) ? type : 'info';
    const duration = timeoutMs || (kind === 'error' ? 9000 : 5000);

    const last = container.lastElementChild;
    if (last && last.dataset.message === text && last.dataset.type === kind) {
      window.clearTimeout(Number(last.dataset.timer || 0));
      last.dataset.timer = String(window.setTimeout(() => dismissToast(last), duration));
      return;
    }

    const node = el('div', { class: 'toast toast-' + kind, dataset: { message: text, type: kind } }, [
      el('span', { class: 'toast-icon', 'aria-hidden': 'true' }),
      el('div', { class: 'toast-msg', text: text }),
      el('button', {
        class: 'toast-close',
        type: 'button',
        'aria-label': 'Tutup notifikasi',
        text: '×',
        onclick: () => dismissToast(node),
      }),
    ]);
    container.appendChild(node);
    node.dataset.timer = String(window.setTimeout(() => dismissToast(node), duration));
    while (container.children.length > 4) container.firstElementChild.remove();
  }

  /* ----------------------------------------------------------------- modals */

  function isModalOpen(id) {
    const backdrop = $(id);
    return Boolean(backdrop && !backdrop.classList.contains('hidden'));
  }

  function openModal(id, focusTarget) {
    const backdrop = $(id);
    if (!backdrop) return;
    backdrop.classList.remove('hidden');
    if (focusTarget) {
      window.setTimeout(() => {
        try {
          focusTarget.focus();
          if (typeof focusTarget.select === 'function' && focusTarget.tagName === 'INPUT' && focusTarget.type !== 'checkbox') {
            focusTarget.select();
          }
        } catch (_e) {
          /* fokus opsional */
        }
      }, 30);
    }
  }

  function hideModal(id) {
    const backdrop = $(id);
    if (backdrop) backdrop.classList.add('hidden');
  }

  function setButtonBusy(button, busy, busyText) {
    if (!button) return;
    if (busy) {
      if (!button.dataset.idleText) button.dataset.idleText = button.textContent;
      button.disabled = true;
      button.classList.add('is-busy');
      if (busyText) button.textContent = busyText;
    } else {
      const idle = button.dataset.idleText || button.textContent;
      button.disabled = false;
      button.classList.remove('is-busy');
      button.textContent = idle;
      delete button.dataset.idleText;
    }
  }

  // Kembalikan tombol submit modal hubungkan ke keadaan idle. Dipanggil saat
  // modal dibuka dan di blok finally agar label tidak pernah tertinggal di
  // "Menyiapkan..."/"Menghubungkan..." setelah percobaan sebelumnya selesai.
  function resetConnectSubmit() {
    const button = $('connect-submit');
    if (!button) return;
    button.disabled = false;
    button.classList.remove('is-busy');
    button.textContent = CONNECT_IDLE_LABEL;
    delete button.dataset.idleText;
  }

  function setConnectProgress(visible, text) {
    const progress = $('connect-progress');
    if (!progress) return;
    progress.textContent = visible ? text || CONNECT_PREFLIGHT_TEXT : '';
    progress.classList.toggle('hidden', !visible);
  }

  function openConfirm(options) {
    $('confirm-title').textContent = options.title || 'Konfirmasi';
    $('confirm-message').textContent = options.message || '';
    const ok = $('confirm-ok');
    ok.textContent = options.confirmLabel || 'Hapus';
    ok.className = 'btn ' + (options.danger === false ? 'primary' : 'danger');
    confirmAction = typeof options.onConfirm === 'function' ? options.onConfirm : null;
    openModal('modal-confirm', ok);
  }

  function closeConfirm() {
    confirmAction = null;
    hideModal('modal-confirm');
  }

  async function handleConfirmOk() {
    const action = confirmAction;
    closeConfirm();
    if (!action) return;
    try {
      await action();
    } catch (err) {
      toast('error', errMessage(err));
    }
  }

  /* -------------------------------------------------------------- elevasi */

  function clearElevationError() {
    const errorEl = $('elevation-error');
    if (!errorEl) return;
    errorEl.textContent = '';
    errorEl.classList.add('hidden');
  }

  function showElevationError(message) {
    const errorEl = $('elevation-error');
    if (!errorEl) {
      toast('error', message);
      return;
    }
    errorEl.textContent = message;
    errorEl.classList.remove('hidden');
  }

  function maybeShowElevationPrompt() {
    if (state.elevationPromptShown) return;
    const info = state.appInfo;
    if (!info || info.is_elevated || !tauri) return;
    state.elevationPromptShown = true;
    clearElevationError();
    openModal('modal-elevation', $('btn-elevation-run'));
  }

  async function handleElevationRun() {
    clearElevationError();
    const runBtn = $('btn-elevation-run');
    const laterBtn = $('btn-elevation-later');
    const exitBtn = $('btn-elevation-exit');
    setButtonBusy(runBtn, true, 'Menjalankan ulang…');
    if (laterBtn) laterBtn.disabled = true;
    if (exitBtn) exitBtn.disabled = true;
    try {
      await invoke('relaunch_as_admin');
      // Proses lama akan segera berakhir; biarkan tombol dalam keadaan sibuk.
    } catch (err) {
      setButtonBusy(runBtn, false);
      if (laterBtn) laterBtn.disabled = false;
      if (exitBtn) exitBtn.disabled = false;
      showElevationError(errMessage(err));
    }
  }

  function handleElevationLater() {
    clearElevationError();
    hideModal('modal-elevation');
  }

  async function handleElevationExit() {
    clearElevationError();
    const exitBtn = $('btn-elevation-exit');
    setButtonBusy(exitBtn, true, 'Keluar…');
    try {
      await invoke('exit_app');
    } catch (err) {
      setButtonBusy(exitBtn, false);
      showElevationError(errMessage(err));
    }
  }

  async function handleBannerElevation(button) {
    setButtonBusy(button, true, 'Menjalankan ulang…');
    try {
      await invoke('relaunch_as_admin');
    } catch (err) {
      setButtonBusy(button, false);
      toast('error', errMessage(err));
    }
  }

  /* -------------------------------------------------------------- navigation */

  function switchTab(tab) {
    const target = ['dashboard', 'profiles', 'allowlist', 'logs'].includes(tab) ? tab : 'dashboard';
    state.activeTab = target;
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.tab === target);
    });
    document.querySelectorAll('.view').forEach((view) => {
      view.classList.toggle('is-active', view.dataset.view === target);
    });
    if (target === 'allowlist') {
      runAllowlistPreviewNow();
    }
    if (target === 'logs') {
      state.unreadLogs = false;
      updateNavLogDot();
      reloadLogs();
    }
  }

  function updateNavLogDot() {
    const dot = $('nav-log-dot');
    if (!dot) return;
    dot.classList.toggle('has-unread', Boolean(state.unreadLogs && state.activeTab !== 'logs'));
  }

  /* ---------------------------------------------------------- app info/banner */

  function renderAppInfo() {
    const info = state.appInfo;
    const meta = $('app-meta');
    meta.replaceChildren();

    const items = [];
    let level = 'warning';

    if (!info) {
      meta.appendChild(el('div', { class: 'meta-row' }, [el('span', { text: 'Memuat info aplikasi…' })]));
    } else {
      const versionValue = el('span', {
        class: 'meta-value',
        text: 'v' + info.version,
        title: 'Konfigurasi: ' + info.config_dir + '\nRuntime: ' + info.runtime_dir,
      });
      meta.appendChild(el('div', { class: 'meta-row' }, [el('span', { text: 'Versi' }), versionValue]));

      meta.appendChild(
        el('div', { class: 'meta-row' }, [
          el('span', { text: 'Administrator' }),
          el('span', {
            class: 'badge ' + (info.is_elevated ? 'ok' : 'err'),
            text: info.is_elevated ? 'Ya' : 'Tidak',
          }),
        ]),
      );

      meta.appendChild(
        el('div', { class: 'meta-row' }, [
          el('span', { text: 'Sidecar' }),
          el('span', {
            class: 'badge ' + (info.resources_ready ? 'ok' : 'err'),
            text: info.resources_ready ? 'Siap' : 'Belum lengkap',
            title: info.resources_dir || 'Direktori resource tidak ditemukan',
          }),
        ]),
      );

      if (info.openconnect_version) {
        meta.appendChild(
          el('div', { class: 'meta-row' }, [
            el('span', { text: 'OpenConnect' }),
            el('span', {
              class: 'meta-value',
              text: shortOpenconnectVersion(info.openconnect_version),
              title: info.openconnect_version,
            }),
          ]),
        );
      }

      meta.appendChild(
        el('div', { class: 'meta-row' }, [
          el('span', { text: 'Kredensial' }),
          el('span', {
            class: 'meta-value',
            text: info.credential_backend,
            title: info.credential_backend,
          }),
        ]),
      );

      if (!info.is_elevated) {
        items.push(
          'SplitForti tidak berjalan sebagai Administrator. Klik "Jalankan sebagai Administrator" atau jalankan ulang aplikasi sebagai Administrator agar rute dan aturan DNS dapat diterapkan.',
        );
      }
      if (!info.resources_ready) {
        level = 'error';
        items.push(
          'Resource OpenConnect belum lengkap (openconnect.exe, wintun.dll, vpnc-script-win.js, splitforti-script.js). ' +
            (info.resources_dir ? 'Direktori yang diperiksa: ' + info.resources_dir : 'Direktori resource tidak ditemukan.'),
        );
      }
    }

    if (!tauri) {
      level = 'error';
      items.unshift(
        'Jembatan Tauri tidak tersedia. Jalankan aplikasi melalui SplitForti, bukan dengan membuka index.html langsung di peramban.',
      );
    }

    const banner = $('global-banner');
    if (items.length > 0) {
      banner.className = 'banner' + (level === 'error' ? ' error' : '');
      const children = [
        el('strong', { text: level === 'error' ? 'Perhatian' : 'Peringatan' }),
        ...items.map((text) => el('span', { text: text })),
      ];
      if (info && !info.is_elevated && tauri) {
        const elevateBtn = el('button', {
          type: 'button',
          class: 'btn primary',
          id: 'btn-banner-elevate',
          text: 'Jalankan sebagai Administrator',
        });
        elevateBtn.addEventListener('click', () => handleBannerElevation(elevateBtn));
        children.push(el('div', { class: 'banner-actions' }, [elevateBtn]));
      }
      banner.replaceChildren(...children);
    } else {
      banner.className = 'banner hidden';
      banner.replaceChildren();
    }
  }

  async function refreshAppInfo() {
    try {
      const info = await invoke('get_app_info');
      if (info) {
        state.appInfo = info;
        renderAppInfo();
      }
    } catch (err) {
      toast('error', 'Gagal memuat info aplikasi: ' + errMessage(err));
    }
  }

  /* --------------------------------------------------------------- pembaruan */

  function updateBusy() {
    return state.update.checking || state.update.installing || state.update.restartScheduled;
  }

  function updateModeLabel(mode) {
    if (mode === 'installer') return 'installer (NSIS)';
    if (mode === 'portable') return 'portabel (satu berkas)';
    return mode ? String(mode) : '-';
  }

  function formatBytes(bytes) {
    const value = Number(bytes);
    if (!Number.isFinite(value) || value < 0) return '0 B';
    if (value < 1024) return Math.round(value) + ' B';
    if (value < 1024 * 1024) return (value / 1024).toFixed(1) + ' KB';
    return (value / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function formatUpdateDate(value) {
    if (!value) return '';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    try {
      return new Intl.DateTimeFormat('id-ID', { dateStyle: 'long', timeStyle: 'short' }).format(date);
    } catch (_e) {
      return date.toLocaleString();
    }
  }

  function renderUpdateSidebar() {
    const button = $('btn-check-update');
    const note = $('update-note');
    if (!button) return;
    const u = state.update;
    let label = 'Periksa Pembaruan';
    let noteText = '';
    let noteKind = '';
    let disabled = false;

    if (!tauri) {
      label = 'Pembaruan tidak tersedia';
      noteText = 'Jalankan SplitForti untuk memeriksa pembaruan.';
      noteKind = 'error';
      disabled = true;
    } else if (u.restartScheduled) {
      label = 'Menjalankan ulang...';
      noteText = 'Pembaruan siap dipasang.';
      noteKind = 'accent';
      disabled = true;
    } else if (u.installing) {
      label = 'Memasang pembaruan...';
      const phase = u.progress && u.progress.phase ? u.progress.phase : '';
      noteText = UPDATE_PHASE_LABEL[phase] || 'Menyiapkan pembaruan...';
      noteKind = 'accent';
      disabled = true;
    } else if (u.checking) {
      label = 'Memeriksa...';
      noteText = 'Menghubungi GitHub.';
      disabled = true;
    } else if (u.info && u.info.has_update) {
      label = 'Pembaruan v' + u.info.latest_version + ' tersedia';
      noteText = 'Klik untuk melihat detail dan memasang.';
      noteKind = 'accent';
    } else if (u.info && !u.info.has_update) {
      noteText = 'SplitForti sudah versi terbaru.';
    } else if (u.error) {
      noteText = 'Pembaruan belum dapat diperiksa. Klik untuk coba lagi.';
      noteKind = 'error';
    }

    button.textContent = label;
    button.disabled = disabled;
    button.classList.toggle('has-update', Boolean(u.info && u.info.has_update && !updateBusy()));
    if (note) {
      note.textContent = noteText;
      note.className = 'update-note' + (noteKind ? ' ' + noteKind : '') + (noteText ? '' : ' hidden');
    }
  }

  function renderUpdateInstallControls() {
    const u = state.update;
    const info = u.info;
    const phase = state.status ? state.status.phase : 'disconnected';
    const warning = $('update-vpn-warning');
    const installBtn = $('btn-install-update');
    if (!warning || !installBtn) return;

    const showWarning = Boolean(
      info && info.has_update && !u.installing && !u.restartScheduled && phase !== 'disconnected',
    );
    warning.classList.toggle('hidden', !showWarning);
    warning.textContent = showWarning ? 'Putuskan VPN terlebih dahulu sebelum memasang pembaruan.' : '';

    if (!info || !info.has_update || u.checking) {
      installBtn.classList.add('hidden');
      return;
    }
    installBtn.classList.remove('hidden');
    installBtn.disabled = updateBusy() || phase !== 'disconnected';
    installBtn.textContent = u.restartScheduled
      ? 'Menjalankan ulang...'
      : u.installing
        ? 'Memproses pembaruan...'
        : 'Unduh & Pasang Pembaruan';
  }

  function renderUpdateModal() {
    const u = state.update;
    const info = u.info;

    const summary = $('update-summary');
    if (summary) {
      const currentVersion =
        info && info.current_version ? info.current_version : state.appInfo ? state.appInfo.version : '';
      const mode = info && info.mode ? info.mode : '';
      summary.replaceChildren(
        el('div', { class: 'update-summary-item' }, [
          el('span', { text: 'Versi terpasang' }),
          el('strong', { text: currentVersion ? 'v' + currentVersion : 'Memuat...' }),
        ]),
        el('div', { class: 'update-summary-item' }, [
          el('span', { text: 'Mode pembaruan' }),
          el('strong', { text: mode ? updateModeLabel(mode) : '-' }),
        ]),
      );
    }

    const checking = $('update-checking');
    if (checking) checking.classList.toggle('hidden', !u.checking);

    const errorEl = $('update-error');
    if (errorEl) {
      errorEl.textContent = u.error || '';
      errorEl.classList.toggle('hidden', !u.error);
    }

    const latestEl = $('update-latest');
    const showLatest = Boolean(info && !info.has_update && !u.checking && !u.error);
    if (latestEl) {
      latestEl.textContent = showLatest
        ? 'SplitForti v' + (info.current_version || '') + ' adalah versi terbaru yang tersedia.'
        : '';
      latestEl.classList.toggle('hidden', !showLatest);
    }

    const available = $('update-available');
    const showAvailable = Boolean(info && info.has_update && !u.checking);
    if (available) available.classList.toggle('hidden', !showAvailable);
    if (showAvailable) {
      const versionEl = $('update-version');
      if (versionEl) versionEl.textContent = 'Versi baru: v' + info.latest_version;
      const badgeEl = $('update-mode-badge');
      if (badgeEl) badgeEl.textContent = updateModeLabel(info.mode);
      const dateEl = $('update-date');
      if (dateEl) {
        const dateText = formatUpdateDate(info.date);
        dateEl.textContent = dateText ? 'Dirilis ' + dateText : '';
        dateEl.classList.toggle('hidden', !dateText);
      }
      const notesEl = $('update-notes');
      if (notesEl) {
        notesEl.textContent = info.notes ? 'Catatan rilis:\n' + info.notes : 'Tidak ada catatan rilis.';
      }
    }

    const progressWrap = $('update-progress');
    const showProgress = Boolean((u.installing || u.restartScheduled) && u.progress);
    if (progressWrap) progressWrap.classList.toggle('hidden', !showProgress);
    if (showProgress) {
      const p = u.progress || {};
      const phase = String(p.phase || 'downloading');
      const label = UPDATE_PHASE_LABEL[phase] || 'Memproses pembaruan...';
      const downloaded = Number(p.downloaded_bytes) || 0;
      const total = typeof p.total_bytes === 'number' ? p.total_bytes : null;
      let percent = null;
      if (typeof p.percent === 'number' && Number.isFinite(p.percent)) {
        percent = Math.max(0, Math.min(100, p.percent));
      } else if (phase !== 'downloading') {
        percent = 100;
      }
      const indeterminate = percent === null;
      $('update-progress-label').textContent = label;
      $('update-progress-percent').textContent = percent === null ? '' : Math.round(percent) + '%';
      $('update-progress-fill').style.width = (percent === null ? 12 : percent) + '%';
      let detail = '';
      if (phase === 'downloading') {
        if (total && total > 0) detail = formatBytes(downloaded) + ' / ' + formatBytes(total);
        else if (downloaded > 0) detail = formatBytes(downloaded) + ' diunduh';
      } else if (downloaded > 0) {
        detail = formatBytes(downloaded);
      }
      $('update-progress-detail').textContent = detail;
      progressWrap.classList.toggle('is-indeterminate', indeterminate);
    }

    const modeHint = $('update-mode-hint');
    if (modeHint) {
      const mode = info && info.mode;
      let hint = 'Pembaruan diperiksa dari manifest latest.json bertanda tangan pada rilis GitHub.';
      if (mode === 'installer') {
        hint =
          'Mode installer (NSIS): installer resmi diunduh, tanda tangannya diverifikasi, lalu pemasangan menggantikan versi lama dan SplitForti dijalankan ulang.';
      } else if (mode === 'portable') {
        hint =
          'Mode portabel: executable baru ditulis di folder SplitForti dan diverifikasi tanda tangannya, lalu menggantikan executable lama saat aplikasi ditutup untuk dijalankan ulang. Folder executable harus dapat ditulis.';
      }
      modeHint.textContent = hint;
    }

    renderUpdateInstallControls();

    const lockClose = u.installing || u.restartScheduled;
    ['update-close', 'update-close-x'].forEach((id) => {
      const btn = $(id);
      if (btn) btn.disabled = lockClose;
    });
    const recheck = $('update-recheck');
    if (recheck) {
      recheck.disabled = updateBusy();
      recheck.textContent = u.checking ? 'Memeriksa...' : 'Periksa Ulang';
    }
  }

  function renderUpdateUI() {
    renderUpdateSidebar();
    renderUpdateModal();
  }

  function closeUpdateModal() {
    if (state.update.installing || state.update.restartScheduled) return;
    hideModal('modal-update');
  }

  async function checkForUpdate(options) {
    const opts = options || {};
    const u = state.update;
    if (updateBusy()) return;
    u.checking = true;
    u.error = null;
    renderUpdateUI();
    try {
      const info = await invoke('check_update');
      u.info = info || null;
      u.error = null;
      if (!opts.silent) {
        if (info && info.has_update) {
          toast('info', 'Pembaruan SplitForti v' + info.latest_version + ' tersedia.');
        } else {
          toast('success', 'SplitForti sudah memakai versi terbaru.');
        }
      }
    } catch (err) {
      u.error = errMessage(err);
      if (!opts.silent) toast('error', 'Gagal memeriksa pembaruan: ' + u.error);
    } finally {
      u.checking = false;
      renderUpdateUI();
    }
  }

  function handleCheckUpdateClick() {
    if (!tauri) {
      toast('error', 'Jembatan Tauri tidak tersedia. Jalankan aplikasi melalui SplitForti.');
      return;
    }
    openModal('modal-update', $('update-recheck'));
    const u = state.update;
    if (!u.info && !updateBusy()) checkForUpdate({ silent: false });
  }

  async function handleInstallUpdate() {
    const u = state.update;
    if (updateBusy() || !u.info || !u.info.has_update) return;
    const phase = state.status ? state.status.phase : 'disconnected';
    if (phase !== 'disconnected') {
      u.error = 'Putuskan VPN terlebih dahulu sebelum memasang pembaruan.';
      renderUpdateUI();
      return;
    }
    u.error = null;
    u.installing = true;
    u.restartScheduled = false;
    u.progress = { phase: 'downloading', downloaded_bytes: 0, total_bytes: null, percent: null };
    renderUpdateUI();
    try {
      const outcome = await invoke('install_update');
      if (outcome === 'portable_scheduled' || outcome === 'installer_started') {
        const portable = outcome === 'portable_scheduled';
        u.installing = false;
        u.restartScheduled = true;
        const last = u.progress || {};
        u.progress = {
          phase: 'restarting',
          downloaded_bytes: Number(last.downloaded_bytes) || 0,
          total_bytes: typeof last.total_bytes === 'number' ? last.total_bytes : null,
          percent: 100,
        };
        renderUpdateUI();
        toast(
          'info',
          portable
            ? 'SplitForti akan ditutup sebentar lalu dibuka ulang dengan versi baru.'
            : 'Installer pembaruan dijalankan. SplitForti akan ditutup lalu dijalankan ulang.',
        );
        window.setTimeout(async () => {
          try {
            await invoke('exit_app');
          } catch (err) {
            state.update.restartScheduled = false;
            state.update.error =
              'Pembaruan sudah disiapkan, tetapi aplikasi gagal ditutup otomatis: ' +
              errMessage(err) +
              '. Tutup SplitForti secara manual untuk menyelesaikan pemasangan.';
            renderUpdateUI();
          }
        }, portable ? 800 : 0);
      } else {
        u.installing = false;
        u.progress = null;
        u.error = 'Hasil pemasangan pembaruan tidak dikenal: ' + String(outcome);
        renderUpdateUI();
      }
    } catch (err) {
      u.installing = false;
      u.progress = null;
      u.error = errMessage(err);
      renderUpdateUI();
      toast('error', 'Gagal memasang pembaruan: ' + u.error);
    }
  }

  function onUpdateProgressEvent(payload) {
    const u = state.update;
    if (!payload || typeof payload !== 'object') return;
    if (!u.installing && !u.restartScheduled) return;
    u.progress = {
      phase: String(payload.phase || ''),
      downloaded_bytes: Number(payload.downloaded_bytes) || 0,
      total_bytes: typeof payload.total_bytes === 'number' ? payload.total_bytes : null,
      percent: typeof payload.percent === 'number' ? payload.percent : null,
    };
    renderUpdateUI();
  }

  async function syncFromBackend() {
    try {
      const [status, info] = await Promise.all([invoke('get_status'), invoke('get_app_info')]);
      if (info) {
        state.appInfo = info;
        renderAppInfo();
      }
      if (status) applyStatus(status);
    } catch (err) {
      toast('error', 'Gagal menyinkronkan status: ' + errMessage(err));
    }
  }

  /* ----------------------------------------------------------------- status */

  function selectedProfileItem() {
    return state.profiles.find((item) => item.profile.id === state.selectedProfileId) || null;
  }

  function renderProfileSelect() {
    const select = $('dashboard-profile');
    const ids = state.profiles.map((item) => item.profile.id);
    if (!ids.includes(state.selectedProfileId)) {
      state.selectedProfileId = ids.length > 0 ? ids[0] : '';
    }
    select.replaceChildren(
      ...state.profiles.map((item) =>
        el('option', {
          value: item.profile.id,
          text: item.profile.name + ' — ' + item.profile.gateway,
        }),
      ),
    );
    if (state.selectedProfileId) select.value = state.selectedProfileId;
    const phase = state.status ? state.status.phase : 'disconnected';
    select.disabled = phase !== 'disconnected';
  }

  function updateDocumentTitle() {
    const s = state.status;
    if (s && s.phase === 'connected' && s.active_profile_name) {
      document.title = s.active_profile_name + ' (Terhubung) — SplitForti';
    } else if (s && s.phase === 'connecting' && s.active_profile_name) {
      document.title = 'Menghubungkan ' + s.active_profile_name + '… — SplitForti';
    } else {
      document.title = 'SplitForti';
    }
  }

  function renderConnectionSteps(status, phase) {
    const panel = $('connect-steps');
    if (!panel) return;
    const show = phase === 'connecting' || phase === 'connected';
    panel.classList.toggle('hidden', !show);
    if (!show) return;
    panel.dataset.phase = phase;

    const rawStep = status && typeof status.step === 'string' ? status.step : '';
    const isReady = phase === 'connected' || rawStep === 'ready';
    const orderIndex = CONNECT_STEP_ORDER.indexOf(rawStep);
    const currentIndex = isReady ? CONNECT_STEP_TOTAL - 1 : Math.max(0, orderIndex + 1);
    const items = $('connect-step-list').querySelectorAll('li[data-index]');
    items.forEach((item) => {
      const index = Number(item.dataset.index);
      const done = isReady || index < currentIndex;
      const current = !isReady && index === currentIndex;
      item.classList.toggle('is-done', done);
      item.classList.toggle('is-current', current);
      if (current) item.setAttribute('aria-current', 'step');
      else item.removeAttribute('aria-current');
    });

    const title = $('connect-step-current');
    const detail = $('connect-step-detail');
    const meta = CONNECT_STEP_META[rawStep] || CONNECT_STEP_META.starting;
    if (isReady) {
      title.textContent = 'Sesi siap';
      detail.textContent = (status && status.step_detail) || CONNECT_STEP_META.ready.hint;
    } else {
      const label = orderIndex >= 0 ? meta.label : 'Menyiapkan koneksi';
      title.textContent =
        status && status.prompt
          ? 'Menunggu jawaban verifikasi'
          : 'Langkah ' + (currentIndex + 1) + '/' + CONNECT_STEP_TOTAL + ' - ' + label;
      detail.textContent = (status && status.step_detail) || meta.hint;
    }
  }

  function renderStatus() {
    const s =
      state.status || {
        phase: 'disconnected',
        step: 'idle',
        step_detail: null,
        active_profile_id: null,
        active_profile_name: null,
        assigned_ip: null,
        interface: null,
        dns_servers: [],
        routes: [],
        domains: [],
        prompt: null,
        last_error: null,
        warnings: [],
      };
    const phase = s.phase || 'disconnected';
    const label = phaseLabel(phase);
    const profileName = s.active_profile_name || 'VPN';

    // Sidebar
    $('sidebar-phase-dot').dataset.phase = phase;
    $('sidebar-phase-text').textContent = label;

    // Kartu status
    const card = $('status-card');
    card.dataset.phase = phase;
    const badge = $('phase-badge');
    badge.dataset.phase = phase;
    badge.textContent = label;

    let title = 'VPN belum terhubung';
    let subtitle = 'Pilih profil lalu hubungkan untuk mengaktifkan rute dan DNS internal.';
    if (phase === 'connecting') {
      const stepHint =
        s.step_detail ||
        (CONNECT_STEP_META[s.step] && CONNECT_STEP_META[s.step].hint) ||
        'Menyiapkan koneksi...';
      title = 'Menghubungkan ke ' + profileName + '…';
      subtitle = s.prompt ? 'openconnect menunggu jawaban verifikasi Anda.' : stepHint;
    } else if (phase === 'connected') {
      title = profileName + ' terhubung';
      subtitle = 'Halaman internal diarahkan lewat VPN; halaman eksternal tetap memakai koneksi internet biasa.';
    } else if (phase === 'disconnecting') {
      title = 'Memutuskan koneksi…';
      subtitle = 'Menghentikan openconnect dan membersihkan rute serta aturan DNS internal.';
    } else if (s.last_error) {
      subtitle = 'Koneksi sebelumnya berakhir dengan kesalahan. Periksa detail di bawah, lalu coba lagi.';
    }
    $('status-title').textContent = title;
    $('status-subtitle').textContent = subtitle;
    renderConnectionSteps(s, phase);

    // Tombol aksi
    const actions = [];
    const selected = selectedProfileItem();
    if (phase === 'disconnected') {
      if (state.profiles.length === 0) {
        actions.push(
          el('button', {
            class: 'btn primary',
            type: 'button',
            text: 'Tambah Profil',
            onclick: () => openEditor(null),
          }),
        );
        actions.push(
          el('button', { class: 'btn ghost', type: 'button', text: 'Impor Konfigurasi', onclick: openImportModal }),
        );
      } else {
        actions.push(
          el('button', {
            class: 'btn primary',
            type: 'button',
            text: 'Hubungkan VPN',
            disabled: !selected,
            onclick: () => {
              const item = selectedProfileItem();
              if (item) openConnectModal(item);
            },
          }),
        );
      }
    } else if (phase === 'connecting' || phase === 'connected') {
      actions.push(el('button', { class: 'btn danger', type: 'button', text: 'Putuskan VPN', onclick: doDisconnect }));
    } else {
      actions.push(el('button', { class: 'btn danger', type: 'button', text: 'Memutuskan…', disabled: true }));
    }
    actions.push(
      el('button', {
        class: 'btn ghost small',
        type: 'button',
        text: 'Sinkronkan',
        title: 'Sinkronkan status dan info aplikasi dari backend',
        onclick: syncFromBackend,
      }),
    );
    $('status-actions').replaceChildren(...actions);

    // Pemilih profil (hanya saat terputus)
    const showPicker = phase === 'disconnected' && state.profiles.length > 0;
    $('dashboard-picker').hidden = !showPicker;
    $('dashboard-profile').disabled = !showPicker;

    // Kesalahan
    const errorBox = $('status-error');
    if (s.last_error) {
      errorBox.classList.remove('hidden');
      errorBox.replaceChildren(
        el('div', { class: 'alert-title', text: 'Kesalahan' }),
        el('div', { text: s.last_error }),
      );
    } else {
      errorBox.classList.add('hidden');
      errorBox.replaceChildren();
    }

    // Peringatan
    const warnings = Array.isArray(s.warnings) ? s.warnings : [];
    const warningBox = $('status-warnings');
    if (warnings.length > 0) {
      warningBox.classList.remove('hidden');
      warningBox.replaceChildren(
        el('div', { class: 'alert-title', text: 'Peringatan (' + warnings.length + ')' }),
        el('ul', { class: 'alert-list' }, warnings.map((w) => el('li', { text: w }))),
      );
    } else {
      warningBox.classList.add('hidden');
      warningBox.replaceChildren();
    }

    // Prompt inline
    const promptBox = $('status-prompt');
    if (s.prompt) {
      const kindLabel = s.prompt.kind === 'otp' ? 'OTP' : 'Verifikasi';
      promptBox.classList.remove('hidden');
      promptBox.replaceChildren(
        el('div', {}, [el('strong', { text: kindLabel + ': ' }), document.createTextNode(s.prompt.message)]),
        el('div', { class: 'alert-actions' }, [
          el('button', {
            class: 'btn small',
            type: 'button',
            text: 'Jawab…',
            onclick: () => openModal('modal-prompt', $('prompt-input')),
          }),
        ]),
      );
    } else {
      promptBox.classList.add('hidden');
      promptBox.replaceChildren();
    }

    // Statistik
    const assignedIp = s.assigned_ip || '—';
    const ipEl = $('stat-ip');
    ipEl.textContent = assignedIp;
    ipEl.classList.toggle('is-mono', assignedIp !== '—');

    const iface = s.interface || '—';
    const ifaceEl = $('stat-interface');
    ifaceEl.textContent = iface;
    ifaceEl.classList.toggle('is-mono', iface !== '—');

    const showSession = phase !== 'disconnected';
    const allow = normalizeAllowlist(state.allowlist);
    const routesShown = showSession ? s.routes || [] : allow.routes;
    const domainsShown = showSession ? s.domains || [] : allow.domains;
    $('stat-routes-count').textContent = String(routesShown.length);
    $('stat-domains-count').textContent = String(domainsShown.length);
    $('stat-routes-count').title = showSession ? 'Rute IPv4 sesi aktif' : 'Target rute IPv4 dari allowlist global';
    $('stat-domains-count').title = showSession ? 'Domain internal sesi aktif' : 'Target domain internal dari allowlist global';

    $('routes-list-title').textContent = showSession
      ? 'Rute Internal Aktif'
      : 'Target Rute Internal (Allowlist Global)';
    $('domains-list-title').textContent = showSession
      ? 'Domain Internal Aktif'
      : 'Target Domain Internal (Allowlist Global)';

    // Daftar detail
    renderChipList(
      $('dns-list'),
      s.dns_servers,
      'dns',
      phase === 'connected' ? 'Sesi tidak melaporkan DNS internal.' : 'Belum ada sesi aktif.',
    );
    renderChipList(
      $('routes-list'),
      routesShown,
      'route',
      showSession
        ? 'Sesi tidak melaporkan rute internal.'
        : 'Allowlist global belum berisi rute IPv4. Atur di menu Allowlist.',
    );
    renderChipList(
      $('domains-list'),
      domainsShown,
      'domain',
      showSession
        ? 'Tidak ada domain internal aktif.'
        : 'Allowlist global belum berisi domain internal. Atur di menu Allowlist.',
    );

    // Profil aktif
    const info = $('active-profile-info');
    info.replaceChildren();
    if (s.active_profile_id || s.active_profile_name) {
      const match = state.profiles.find((item) => item.profile.id === s.active_profile_id);
      const profile = match ? match.profile : null;
      appendKv(info, 'Profil', s.active_profile_name || '—');
      appendKv(info, 'Gateway', profile ? profile.gateway : '—');
      appendKv(info, 'Username', profile ? profile.username : '—');
      appendKv(info, 'Protokol', profile ? protocolLabel(profile.protocol) : '—');
      appendKv(info, 'Fase', label);
      appendKv(info, 'ID Profil', el('span', { class: 'chip', text: s.active_profile_id || '—' }));
    } else {
      appendKv(info, 'Status', 'Tidak ada sesi VPN aktif.');
      appendKv(info, 'Petunjuk', 'Pilih profil di atas lalu klik "Hubungkan VPN".');
    }

    updateDocumentTitle();
  }

  function applyStatus(status) {
    if (!status) return;
    state.status = status;
    const phase = status.phase || 'disconnected';

    // Modal password ditutup begitu sesi mulai menghubungkan.
    if (phase !== 'disconnected' && isModalOpen('modal-connect')) hideModal('modal-connect');

    renderProfileSelect();
    renderProfiles();
    renderStatus();
    syncPromptModal();
    if (isModalOpen('modal-update')) renderUpdateInstallControls();

    if (status.last_error) {
      if (status.last_error !== state.lastShownError) {
        state.lastShownError = status.last_error;
        toast('error', status.last_error);
      }
    } else {
      state.lastShownError = null;
    }

    const warnings = Array.isArray(status.warnings) ? status.warnings : [];
    const key = JSON.stringify(warnings);
    if (state.lastWarningsKey !== null && key !== state.lastWarningsKey) {
      let previous = [];
      try {
        previous = JSON.parse(state.lastWarningsKey) || [];
      } catch (_e) {
        previous = [];
      }
      for (const warning of warnings) {
        if (!previous.includes(warning)) toast('warning', warning);
      }
    }
    state.lastWarningsKey = key;
  }

  function renderSessionViews() {
    renderProfileSelect();
    renderProfiles();
    renderStatus();
  }

  /* -------------------------------------------------------- prompt / OTP UI */

  function syncPromptModal() {
    const prompt = state.status ? state.status.prompt : null;
    const backdrop = $('modal-prompt');
    if (!prompt) {
      state.promptKey = null;
      if (!backdrop.classList.contains('hidden')) hideModal('modal-prompt');
      return;
    }
    const key = String(prompt.kind) + '|' + String(prompt.message);
    const wasHidden = backdrop.classList.contains('hidden');
    if (state.promptKey !== key) {
      state.promptKey = key;
      $('prompt-title').textContent = prompt.kind === 'otp' ? 'Kode Verifikasi (OTP)' : 'Verifikasi Diperlukan';
      $('prompt-message').textContent = prompt.message || 'Masukkan jawaban yang diminta.';
      $('prompt-label').textContent = prompt.kind === 'otp' ? 'Kode OTP / token' : 'Jawaban';
      const input = $('prompt-input');
      input.value = '';
      input.placeholder = prompt.kind === 'otp' ? 'mis. 123456' : 'Ketik jawaban';
    }
    if (wasHidden) openModal('modal-prompt', $('prompt-input'));
  }

  async function handlePromptSubmit(event) {
    event.preventDefault();
    if (state.promptBusy) return;
    const input = $('prompt-input');
    const code = input.value.trim();
    if (!code) {
      toast('warning', 'Masukkan jawaban terlebih dahulu.');
      input.focus();
      return;
    }
    state.promptBusy = true;
    setButtonBusy($('prompt-submit'), true, 'Mengirim…');
    try {
      await invoke('submit_otp', { code: code });
      input.value = '';
    } catch (err) {
      toast('error', errMessage(err));
      input.focus();
    } finally {
      state.promptBusy = false;
      setButtonBusy($('prompt-submit'), false, 'Kirim Jawaban');
    }
  }

  async function handlePromptCancel() {
    await doDisconnect();
  }

  async function doDisconnect() {
    try {
      await invoke('disconnect');
    } catch (err) {
      toast('error', errMessage(err));
    }
  }

  /* ------------------------------------------------------------ connect UI */

  function openConnectModal(item) {
    const phase = state.status ? state.status.phase : 'disconnected';
    if (phase !== 'disconnected') {
      toast('info', 'Masih ada sesi VPN yang aktif. Putuskan terlebih dahulu.');
      return;
    }
    const p = item.profile;
    const allow = normalizeAllowlist(state.allowlist);
    state.connectTargetId = p.id;
    const allowText =
      allow.routes.length + allow.domains.length > 0
        ? 'Allowlist global: ' +
          allow.routes.length +
          ' rute IPv4 · ' +
          allow.domains.length +
          ' domain internal'
        : 'Allowlist global masih kosong — atur dulu di menu Allowlist';
    $('connect-profile-summary').replaceChildren(
      el('strong', { text: p.name }),
      el('span', {
        text: p.gateway + ' · ' + (p.username || 'tanpa username') + ' · ' + protocolLabel(p.protocol),
      }),
      el('span', { text: allowText }),
    );

    const password = $('connect-password');
    password.value = '';
    $('connect-remember').checked = Boolean(item.has_saved_password);
    if (item.has_saved_password) {
      password.placeholder = 'Kosongkan untuk memakai password tersimpan';
      $('connect-password-hint').textContent =
        'Password tersimpan di Windows Credential Manager. Isi password baru hanya jika ingin menggantinya.';
      $('connect-remember-hint').textContent =
        'Bila password baru diisi: centang agar disimpan, atau hapus centang untuk memakainya sekali saja (password tersimpan lama dihapus). Bila kolom dikosongkan, password tersimpan tetap dipakai.';
    } else {
      password.placeholder = 'Masukkan password VPN';
      $('connect-password-hint').textContent = 'Belum ada password tersimpan untuk profil ini.';
      $('connect-remember-hint').textContent =
        'Centang agar password disimpan ke Windows Credential Manager untuk pemakaian berikutnya.';
    }
    if (state.connectBusy) {
      setButtonBusy($('connect-submit'), true, 'Menyiapkan…');
      setConnectProgress(true);
    } else {
      resetConnectSubmit();
      setConnectProgress(false);
    }
    openModal('modal-connect', password);
  }

  async function handleConnectSubmit(event) {
    event.preventDefault();
    if (state.connectBusy) return;
    const item = state.profiles.find((entry) => entry.profile.id === state.connectTargetId);
    if (!item) {
      toast('error', 'Profil tidak ditemukan. Muat ulang daftar profil.');
      setConnectProgress(false);
      hideModal('modal-connect');
      return;
    }
    const password = $('connect-password').value;
    const remember = $('connect-remember').checked;
    if (!password && !item.has_saved_password) {
      toast('error', 'Password wajib diisi untuk profil yang belum memiliki password tersimpan.');
      $('connect-password').focus();
      return;
    }
    state.connectBusy = true;
    setButtonBusy($('connect-submit'), true, 'Menyiapkan…');
    setConnectProgress(true);
    try {
      await invoke('connect', {
        profile_id: item.profile.id,
        password: password ? password : null,
        remember_password: Boolean(remember),
      });
      $('connect-password').value = '';
      setConnectProgress(false);
      hideModal('modal-connect');
      switchTab('dashboard');
    } catch (err) {
      setConnectProgress(false);
      toast('error', errMessage(err));
    } finally {
      state.connectBusy = false;
      resetConnectSubmit();
    }
  }

  /* ------------------------------------------------------------ profiles UI */

  async function refreshProfiles() {
    try {
      state.profiles = await invoke('list_profiles');
    } catch (err) {
      toast('error', 'Gagal memuat daftar profil: ' + errMessage(err));
    }
    $('nav-profile-count').textContent = String(state.profiles.length);
    renderSessionViews();
  }

  function renderProfiles() {
    const container = $('profiles-list');
    $('nav-profile-count').textContent = String(state.profiles.length);

    if (state.profiles.length === 0) {
      container.replaceChildren(
        el('div', { class: 'empty-state' }, [
          el('h3', { text: 'Belum ada profil VPN' }),
          el('p', {
            text: 'Tambahkan profil secara manual atau impor konfigurasi openfortivpn/openconnect yang sudah ada. Daftar halaman internal (domain atau IP) yang boleh diakses lewat VPN berlaku global untuk semua profil dan diatur di menu Allowlist.',
          }),
          el('div', { class: 'empty-actions' }, [
            el('button', { class: 'btn primary', type: 'button', text: 'Tambah Profil', onclick: () => openEditor(null) }),
            el('button', { class: 'btn ghost', type: 'button', text: 'Impor Konfigurasi', onclick: openImportModal }),
          ]),
        ]),
      );
      return;
    }

    const phase = state.status ? state.status.phase : 'disconnected';
    const activeId = state.status ? state.status.active_profile_id : null;
    const busy = phase !== 'disconnected';

    const fragment = document.createDocumentFragment();
    for (const item of state.profiles) {
      const p = item.profile;
      const isActive = activeId === p.id && phase !== 'disconnected';

      const titleRow = [
        el('span', { class: 'profile-name', text: p.name }),
        el('span', { class: 'badge accent', text: protocolLabel(p.protocol) }),
        item.has_saved_password
          ? el('span', { class: 'badge ok', text: 'Password tersimpan' })
          : el('span', { class: 'badge neutral', text: 'Tanpa password tersimpan' }),
      ];
      if (isActive) titleRow.push(el('span', { class: 'badge ok', text: phaseLabel(phase) }));

      const metaRow = [
        metaPair('Gateway', p.gateway || '—'),
        metaPair('Username', p.username || '—'),
        metaPair('MTU', String(p.mtu)),
        p.no_dtls ? metaPair('DTLS', 'nonaktif') : null,
        p.server_cert ? metaPair('Pin sertifikat', 'ada') : null,
        p.authgroup ? metaPair('Auth group', p.authgroup) : null,
      ].filter(Boolean);

      const allowRow = [];
      const globalAllow = normalizeAllowlist(state.allowlist);
      if (globalAllow.routes.length === 0 && globalAllow.domains.length === 0) {
        allowRow.push(el('span', { class: 'chip-empty', text: 'Allowlist global kosong — atur halaman internal di menu Allowlist.' }));
      } else {
        allowRow.push(el('span', { class: 'chip', text: 'Allowlist global dipakai bersama' }));
        allowRow.push(el('span', { class: 'chip route', text: globalAllow.routes.length + ' rute IPv4' }));
        allowRow.push(el('span', { class: 'chip domain', text: globalAllow.domains.length + ' domain internal' }));
      }

      const actions = [
        el('button', {
          class: 'btn primary small',
          type: 'button',
          text: 'Hubungkan',
          disabled: busy,
          title: busy ? 'Putuskan sesi aktif terlebih dahulu' : 'Hubungkan memakai profil ini',
          onclick: () => openConnectModal(item),
        }),
        el('button', {
          class: 'btn ghost small',
          type: 'button',
          text: 'Edit',
          onclick: () => openEditor(item),
        }),
        el('button', {
          class: 'btn ghost small',
          type: 'button',
          text: 'Hapus',
          onclick: () => confirmDeleteProfile(item),
        }),
      ];

      fragment.appendChild(
        el('div', { class: 'profile-card' + (isActive ? ' is-active' : '') }, [
          el('div', { class: 'profile-main' }, [
            el('div', { class: 'profile-title-row' }, titleRow),
            el('div', { class: 'profile-meta' }, metaRow),
            el('div', { class: 'profile-allow' }, allowRow),
          ]),
          el('div', { class: 'profile-actions' }, actions),
        ]),
      );
    }
    container.replaceChildren(fragment);
  }

  function confirmDeleteProfile(item) {
    openConfirm({
      title: 'Hapus Profil',
      message:
        'Hapus profil "' +
        item.profile.name +
        '"? Password tersimpan untuk profil ini juga akan dihapus. Sesi VPN yang sedang berjalan tidak terpengaruh.',
      confirmLabel: 'Hapus Profil',
      danger: true,
      onConfirm: async () => {
        await invoke('delete_profile', { id: item.profile.id });
        if (state.editorId === item.profile.id) closeEditor();
        await refreshProfiles();
        toast('success', 'Profil "' + item.profile.name + '" dihapus.');
      },
    });
  }

  function openEditor(item) {
    state.editorOpen = true;
    state.editorId = item ? item.profile.id : null;
    const p = item ? item.profile : null;
    const hasSaved = Boolean(item && item.has_saved_password);

    $('editor-title').textContent = p ? 'Edit Profil' : 'Tambah Profil';
    $('editor-subtitle').textContent = p
      ? 'Perbarui pengaturan untuk "' + p.name + '". Allowlist halaman internal diatur global di menu Allowlist.'
      : 'Isi data gateway dan kredensial profil. Allowlist halaman internal diatur global di menu Allowlist.';

    $('pf-name').value = p ? p.name : '';
    $('pf-protocol').value = p ? p.protocol : 'fortinet';
    $('pf-gateway').value = p ? p.gateway : '';
    $('pf-username').value = p ? p.username : '';

    const password = $('pf-password');
    password.value = '';
    password.placeholder = hasSaved ? 'Kosongkan untuk mempertahankan password tersimpan' : 'Masukkan password (opsional)';
    $('pf-password-hint').textContent = p
      ? hasSaved
        ? 'Password tersimpan di Credential Manager. Isi hanya jika ingin mengganti password.'
        : 'Belum ada password tersimpan. Isi password bila ingin menyimpannya.'
      : 'Password tidak disimpan di profiles.json; disimpan di Windows Credential Manager.';

    $('pf-cert').value = p && p.server_cert ? p.server_cert : '';
    $('pf-authgroup').value = p && p.authgroup ? p.authgroup : '';
    $('pf-mtu').value = p ? String(p.mtu) : '1354';
    $('pf-no-dtls').checked = p ? Boolean(p.no_dtls) : true;
    $('pf-save-password').checked = true;

    $('profiles-list-panel').classList.add('hidden');
    $('profile-editor-panel').classList.remove('hidden');
    switchTab('profiles');
    $('pf-name').focus();
  }

  function closeEditor() {
    state.editorOpen = false;
    state.editorId = null;
    $('profile-editor-panel').classList.add('hidden');
    $('profiles-list-panel').classList.remove('hidden');
  }

  function renderAllowlistPreview(preview, targetId) {
    const container = $(targetId || 'global-allowlist-preview');
    container.replaceChildren();
    const routes = (preview && preview.routes) || [];
    const domains = (preview && preview.domains) || [];
    const errors = (preview && preview.errors) || [];

    const summary = el('div', { class: 'preview-stat-row' }, [
      el('span', { class: 'badge accent', text: routes.length + ' rute' }),
      el('span', { class: 'badge ok', text: domains.length + ' domain' }),
      errors.length > 0
        ? el('span', { class: 'badge err', text: errors.length + ' error' })
        : el('span', { class: 'badge neutral', text: 'valid' }),
    ]);
    container.appendChild(summary);

    if (errors.length > 0) {
      container.appendChild(
        el('div', { class: 'preview-section' }, [
          el('div', { class: 'preview-section-title' }, [
            el('span', { text: 'Kesalahan' }),
            el('span', { class: 'badge err', text: String(errors.length) }),
          ]),
          el(
            'div',
            { class: 'preview-errors' },
            errors.map((message) => el('div', { class: 'preview-error-item', text: message })),
          ),
        ]),
      );
    }

    if (routes.length === 0 && domains.length === 0 && errors.length === 0) {
      container.appendChild(
        el('span', { class: 'chip-empty', text: 'Belum ada entri allowlist. Tambahkan wildcard IPv4 (mis. 10.*), CIDR, IP, atau domain internal.' }),
      );
      return;
    }

    container.appendChild(
      el('div', { class: 'preview-section' }, [
        el('div', { class: 'preview-section-title' }, [
          el('span', { text: 'Rute IPv4' }),
          el('span', { text: String(routes.length) }),
        ]),
        routes.length > 0
          ? el(
              'div',
              { class: 'chip-list' },
              routes.map((route) => el('span', { class: 'chip route', text: route })),
            )
          : el('span', { class: 'chip-empty', text: 'Belum ada rute IPv4.' }),
      ]),
    );

    container.appendChild(
      el('div', { class: 'preview-section' }, [
        el('div', { class: 'preview-section-title' }, [
          el('span', { text: 'Domain / Suffix' }),
          el('span', { text: String(domains.length) }),
        ]),
        domains.length > 0
          ? el(
              'div',
              { class: 'chip-list' },
              domains.map((domain) => el('span', { class: 'chip domain', text: domain })),
            )
          : el('span', { class: 'chip-empty', text: 'Belum ada domain internal.' }),
      ]),
    );
  }

  function scheduleAllowlistPreview() {
    window.clearTimeout(allowlistTimer);
    allowlistTimer = window.setTimeout(() => {
      runAllowlistPreviewNow();
    }, 180);
  }

  async function runAllowlistPreviewNow() {
    window.clearTimeout(allowlistTimer);
    const textarea = $('global-allowlist');
    const text = textarea.value;
    let preview;
    try {
      preview = await invoke('preview_allowlist', { text: text });
    } catch (err) {
      renderAllowlistPreview({ routes: [], domains: [], errors: [errMessage(err)] });
      return null;
    }
    // Abaikan hasil yang sudah kedaluwarsa karena teks berubah lagi.
    if (textarea.value !== text) return null;
    renderAllowlistPreview(preview);
    return preview;
  }

  function updateAllowlistNavCount() {
    const allow = normalizeAllowlist(state.allowlist);
    const count = allow.routes.length + allow.domains.length;
    $('nav-allowlist-count').textContent = String(count);
  }

  function renderAllowlistEditor() {
    const allow = normalizeAllowlist(state.allowlist);
    $('global-allowlist').value = allowlistToText(allow);
    renderAllowlistPreview(allow);
    updateAllowlistNavCount();
  }

  async function refreshAllowlist(updateTextarea) {
    try {
      const allowlist = await invoke('get_allowlist');
      state.allowlist = normalizeAllowlist(allowlist);
    } catch (err) {
      toast('error', 'Gagal memuat allowlist global: ' + errMessage(err));
      return state.allowlist;
    }
    updateAllowlistNavCount();
    if (updateTextarea) renderAllowlistEditor();
    return state.allowlist;
  }

  async function handleAllowlistReload() {
    const allow = await refreshAllowlist(true);
    renderSessionViews();
    toast('info', 'Allowlist global dimuat ulang: ' + allow.routes.length + ' rute IPv4, ' + allow.domains.length + ' domain internal.');
  }

  async function handleAllowlistSave() {
    const text = $('global-allowlist').value;
    const preview = await runAllowlistPreviewNow();
    if (preview && preview.errors && preview.errors.length > 0) {
      toast('error', 'Allowlist belum valid: ' + preview.errors[0]);
      $('global-allowlist').focus();
      return;
    }
    const saveButton = $('btn-allowlist-save');
    setButtonBusy(saveButton, true, 'Menyimpan…');
    try {
      const saved = await invoke('set_allowlist', { text: text });
      state.allowlist = normalizeAllowlist(saved);
      renderAllowlistEditor();
      renderSessionViews();
      toast(
        'success',
        'Allowlist global disimpan (' +
          state.allowlist.routes.length +
          ' rute IPv4, ' +
          state.allowlist.domains.length +
          ' domain internal).',
      );
    } catch (err) {
      toast('error', errMessage(err));
    } finally {
      setButtonBusy(saveButton, false, 'Simpan Allowlist');
    }
  }

  async function handleProfileSubmit(event) {
    event.preventDefault();
    if (state.editorSaving) return;

    const mtuRaw = Number.parseInt($('pf-mtu').value, 10);
    if (!Number.isFinite(mtuRaw) || mtuRaw < 576 || mtuRaw > 1500) {
      toast('error', 'MTU harus berupa angka antara 576 dan 1500.');
      $('pf-mtu').focus();
      return;
    }

    const cert = $('pf-cert').value.trim();
    const authgroup = $('pf-authgroup').value.trim();
    const profile = {
      id: state.editorId || '',
      name: $('pf-name').value,
      protocol: $('pf-protocol').value,
      gateway: $('pf-gateway').value,
      username: $('pf-username').value,
      server_cert: cert ? cert : null,
      authgroup: authgroup ? authgroup : null,
      no_dtls: $('pf-no-dtls').checked,
      mtu: mtuRaw,
      split_routes: [],
      internal_domains: [],
    };
    const password = $('pf-password').value;
    const savePassword = $('pf-save-password').checked;
    const wasEditing = Boolean(state.editorId);

    state.editorSaving = true;
    setButtonBusy($('btn-editor-save'), true, 'Menyimpan…');
    try {
      await invoke('save_profile', {
        profile: profile,
        password: password ? password : null,
        save_password: Boolean(savePassword),
      });
      $('pf-password').value = '';
      toast('success', wasEditing ? 'Profil berhasil diperbarui.' : 'Profil berhasil disimpan.');
      closeEditor();
      await refreshProfiles();
    } catch (err) {
      toast('error', errMessage(err));
    } finally {
      state.editorSaving = false;
      setButtonBusy($('btn-editor-save'), false, 'Simpan Profil');
    }
  }

  /* -------------------------------------------------------------- import UI */

  function importInputKey(content, hint, exportPassword) {
    return content + '\u0000' + hint + '\u0000' + exportPassword;
  }

  function setImportBulkVisible(visible, label) {
    const bulk = $('btn-import-save-all');
    bulk.classList.toggle('hidden', !visible);
    if (label) bulk.textContent = label;
    if (!visible) bulk.disabled = true;
  }

  function invalidateImportPreview() {
    state.importPreview = null;
    state.importPreviewKey = null;
    const box = $('import-preview');
    box.classList.add('hidden');
    box.replaceChildren();
    $('btn-import-save').disabled = true;
    setImportBulkVisible(false);
  }

  function openImportModal() {
    $('import-content').value = '';
    $('import-hint').value = '';
    $('import-export-password').value = '';
    state.importConnection = null;
    $('import-file-name').textContent = 'Belum ada berkas dipilih.';
    $('import-file').value = '';
    invalidateImportPreview();
    openModal('modal-import', $('import-content'));
  }

  async function handleImportFile() {
    const input = $('import-file');
    const file = input.files && input.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      $('import-content').value = text;
      $('import-hint').value = file.name;
      state.importConnection = null;
      $('import-file-name').textContent = file.name + ' (' + file.size.toLocaleString('id-ID') + ' byte)';
      invalidateImportPreview();
    } catch (err) {
      toast('error', 'Gagal membaca berkas: ' + errMessage(err));
    } finally {
      input.value = '';
    }
  }

  function importAllowSection(title, items, chipClass, emptyText) {
    const list = Array.isArray(items) ? items : [];
    return el('div', { class: 'import-section' }, [
      el('h5', { text: title + ' (' + list.length + ')' }),
      list.length > 0
        ? el(
            'div',
            { class: 'chip-list' },
            list.map((value) => el('span', { class: 'chip ' + chipClass, text: String(value) })),
          )
        : el('span', { class: 'chip-empty', text: emptyText }),
    ]);
  }

  function renderImportPreview(preview) {
    const box = $('import-preview');
    const p = preview.profile || {};
    const warnings = Array.isArray(preview.warnings) ? preview.warnings : [];

    const head = el('div', { class: 'import-preview-head' }, [
      el('h4', { text: 'Pratinjau Profil' }),
      el('span', { class: 'badge accent', text: formatLabel(preview.format) }),
    ]);

    const kv = el('dl', { class: 'kv' }, [
      ...kvPair('Nama', p.name || '—'),
      ...kvPair('Protokol', protocolLabel(p.protocol)),
      ...kvPair('Gateway', p.gateway || '—'),
      ...kvPair('Username', p.username || '—'),
      ...kvPair('Pin sertifikat', p.server_cert || '—'),
      ...kvPair('Auth group', p.authgroup || '—'),
      ...kvPair('Nonaktifkan DTLS', p.no_dtls ? 'Ya' : 'Tidak'),
      ...kvPair('MTU', String(p.mtu)),
    ]);

    const passwordBox = preview.has_password
      ? el('div', {
          class: 'password-found',
          text:
            preview.format === 'forticlient-xml'
              ? 'Password tersimpan berhasil didekripsi dari konfigurasi FortiClient. Password tidak ditampilkan di pratinjau dan hanya disimpan bila opsi di bawah dicentang.'
              : 'Password ditemukan di konfigurasi. Password tidak ditampilkan di pratinjau dan hanya disimpan bila opsi di bawah dicentang.',
        })
      : el('div', {
          class: 'password-none',
          text: 'Tidak ada password di konfigurasi. Anda dapat mengisinya lewat Edit Profil atau saat menghubungkan.',
        });

    const sections = [
      head,
      el('div', { class: 'import-section' }, [el('h5', { text: 'Ringkasan Profil' }), kv]),
      el('div', { class: 'import-section' }, [el('h5', { text: 'Kredensial' }), passwordBox]),
      importAllowSection(
        'Rute IPv4',
        p.split_routes,
        'route',
        'Tidak ada rute dari konfigurasi. Tambahkan lewat menu Allowlist agar halaman internal dapat diakses.',
      ),
      importAllowSection('Domain / Suffix Internal', p.internal_domains, 'domain', 'Tidak ada domain internal dari konfigurasi.'),
    ];

    const options = Array.isArray(preview.options) ? preview.options : [];
    if (options.length > 1) {
      const select = el(
        'select',
        { id: 'import-connection' },
        options.map((opt) => {
          const parts = [opt.name || 'Koneksi ' + (Number(opt.index) + 1), opt.gateway || '—'];
          if (opt.username) parts.push(opt.username);
          return el('option', { value: String(opt.index), text: parts.join(' — ') });
        }),
      );
      if (preview.selected_option !== null && preview.selected_option !== undefined) {
        select.value = String(preview.selected_option);
      }
      select.addEventListener('change', () => {
        handleImportPreview(Number(select.value));
      });
      sections.splice(1, 0, el('div', { class: 'field' }, [
        el('label', { for: 'import-connection', text: 'Koneksi VPN dalam berkas (' + options.length + ')' }),
        select,
      ]));
      setImportBulkVisible(true, 'Impor Semua Koneksi (' + options.length + ')');
      $('btn-import-save-all').disabled = false;
    } else {
      setImportBulkVisible(false);
    }

    if (warnings.length > 0) {
      sections.push(
        el('div', { class: 'import-section' }, [
          el('h5', { text: 'Peringatan (' + warnings.length + ')' }),
          el('ul', { class: 'warning-list' }, warnings.map((warning) => el('li', { text: warning }))),
        ]),
      );
    }

    sections.push(
      el('div', { class: 'import-section' }, [
        el('label', { class: 'check' }, [
          el('input', {
            type: 'checkbox',
            id: 'import-save-password',
            checked: Boolean(preview.has_password),
            disabled: !preview.has_password,
          }),
          el('span', { text: 'Simpan password dari konfigurasi ke Windows Credential Manager' }),
        ]),
      ]),
    );

    box.replaceChildren(...sections);
    box.classList.remove('hidden');
  }

  function showImportError(message) {
    const box = $('import-preview');
    box.replaceChildren(el('div', { class: 'alert error', text: message }));
    box.classList.remove('hidden');
  }

  async function handleImportPreview(connectionIndex) {
    const content = $('import-content').value;
    if (!content.trim()) {
      toast('warning', 'Tempel isi konfigurasi atau pilih berkas terlebih dahulu.');
      $('import-content').focus();
      return;
    }
    const hintValue = $('import-hint').value.trim();
    const hint = hintValue ? hintValue : null;
    const exportPassword = $('import-export-password').value;
    const key = importInputKey(content, hintValue, exportPassword);
    const args = {
      content: content,
      hint: hint,
      export_password: exportPassword ? exportPassword : null,
    };
    let selectedIndex = null;
    if (typeof connectionIndex === 'number' && Number.isInteger(connectionIndex) && connectionIndex >= 0) {
      selectedIndex = connectionIndex;
    } else if (Number.isInteger(state.importConnection) && state.importConnection >= 0) {
      selectedIndex = state.importConnection;
    }
    if (selectedIndex !== null) {
      args.connection = selectedIndex;
    }
    setButtonBusy($('btn-import-preview'), true, 'Memproses…');
    try {
      const preview = await invoke('preview_import', args);
      state.importPreview = preview;
      state.importPreviewKey = key;
      if (Number.isInteger(preview.selected_option) && preview.selected_option >= 0) {
        state.importConnection = preview.selected_option;
      }
      renderImportPreview(preview);
      $('btn-import-save').disabled = false;
    } catch (err) {
      state.importPreview = null;
      state.importPreviewKey = null;
      showImportError(errMessage(err));
      $('btn-import-save').disabled = true;
      setImportBulkVisible(false);
    } finally {
      setButtonBusy($('btn-import-preview'), false, 'Pratinjau');
    }
  }

  async function handleImportSave() {
    if (state.importSaving) return;
    const content = $('import-content').value;
    const hintValue = $('import-hint').value.trim();
    const hint = hintValue ? hintValue : null;
    const exportPassword = $('import-export-password').value;
    const key = importInputKey(content, hintValue, exportPassword);
    if (!state.importPreview || state.importPreviewKey !== key) {
      toast('warning', 'Klik "Pratinjau" terlebih dahulu sebelum menyimpan profil.');
      return;
    }
    const saveBox = $('import-save-password');
    const savePassword = Boolean(saveBox && saveBox.checked && !saveBox.disabled);
    const connection =
      state.importPreview.selected_option === null || state.importPreview.selected_option === undefined
        ? null
        : state.importPreview.selected_option;
    const saveButton = $('btn-import-save');
    const bulkButton = $('btn-import-save-all');
    state.importSaving = true;
    bulkButton.disabled = true;
    setButtonBusy(saveButton, true, 'Menyimpan…');
    try {
      const result = await invoke('import_profile', {
        content: content,
        hint: hint,
        export_password: exportPassword ? exportPassword : null,
        connection: connection,
        save_password: savePassword,
      });
      hideModal('modal-import');
      closeEditor();
      switchTab('profiles');
      await refreshAllowlist(true);
      await refreshProfiles();
      let message = 'Profil "' + result.item.profile.name + '" diimpor (' + formatLabel(result.format) + ').';
      if (result.has_password_imported) message += ' Password tersimpan di Credential Manager.';
      toast('success', message);
      if (Array.isArray(result.warnings) && result.warnings.length > 0) {
        toast(
          'warning',
          'Impor selesai dengan ' +
            result.warnings.length +
            ' peringatan. Buka menu Allowlist untuk meninjau allowlist global dan Edit Profil untuk pengaturan.',
        );
      }
    } catch (err) {
      toast('error', errMessage(err));
    } finally {
      state.importSaving = false;
      setButtonBusy(saveButton, false, 'Simpan Profil');
      const currentKey = importInputKey(
        $('import-content').value,
        $('import-hint').value.trim(),
        $('import-export-password').value,
      );
      const stillValid = Boolean(state.importPreview && state.importPreviewKey === currentKey);
      saveButton.disabled = !stillValid;
      bulkButton.disabled = !stillValid;
    }
  }

  async function handleImportSaveAll() {
    if (state.importSaving) return;
    const content = $('import-content').value;
    const hintValue = $('import-hint').value.trim();
    const hint = hintValue ? hintValue : null;
    const exportPassword = $('import-export-password').value;
    const key = importInputKey(content, hintValue, exportPassword);
    if (!state.importPreview || state.importPreviewKey !== key) {
      toast('warning', 'Klik "Pratinjau" terlebih dahulu sebelum mengimpor semua koneksi.');
      return;
    }
    const saveBox = $('import-save-password');
    const savePassword = Boolean(saveBox && saveBox.checked && !saveBox.disabled);
    const bulkButton = $('btn-import-save-all');
    const saveButton = $('btn-import-save');
    state.importSaving = true;
    saveButton.disabled = true;
    setButtonBusy(bulkButton, true, 'Mengimpor…');
    try {
      const result = await invoke('import_all', {
        content: content,
        hint: hint,
        export_password: exportPassword ? exportPassword : null,
        save_password: savePassword,
      });
      hideModal('modal-import');
      closeEditor();
      switchTab('profiles');
      await refreshAllowlist(true);
      await refreshProfiles();
      let message =
        result.items.length + ' koneksi diimpor (' + formatLabel(result.format) + ').';
      if (result.passwords_imported > 0) {
        message += ' ' + result.passwords_imported + ' password tersimpan di Credential Manager.';
      }
      toast('success', message);
      const warnings = Array.isArray(result.warnings) ? result.warnings : [];
      for (const warning of warnings.slice(0, 2)) toast('warning', warning);
      if (warnings.length > 2) {
        toast('warning', 'Masih ada ' + (warnings.length - 2) + ' peringatan lain saat impor.');
      }
    } catch (err) {
      toast('error', errMessage(err));
    } finally {
      state.importSaving = false;
      setButtonBusy(bulkButton, false, 'Impor Semua Koneksi');
      const currentKey = importInputKey(
        $('import-content').value,
        $('import-hint').value.trim(),
        $('import-export-password').value,
      );
      const stillValid = Boolean(state.importPreview && state.importPreviewKey === currentKey);
      bulkButton.disabled = !stillValid;
      saveButton.disabled = !stillValid;
    }
  }

  /* ------------------------------------------------------------------ logs */

  function trimLogs() {
    if (state.logs.length > MAX_LOGS) state.logs.splice(0, state.logs.length - MAX_LOGS);
  }

  function logMatchesFilter(entry, filter) {
    return filter === 'all' || entry.stream === filter;
  }

  function createLogRow(entry) {
    const stream = TERMINAL_STREAMS.includes(entry.stream) ? entry.stream : 'app';
    return el('div', { class: 'log-row' + (stream === 'stderr' ? ' is-stderr' : '') }, [
      el('span', { class: 'log-time', text: formatTime(entry.timestamp_ms) }),
      el('span', { class: 'log-stream stream-' + stream, text: String(entry.stream) }),
      el('span', { class: 'log-line', text: String(entry.line) }),
    ]);
  }

  function renderLogs() {
    const consoleEl = $('log-console');
    const entries = state.logs.filter((entry) => logMatchesFilter(entry, state.logFilter));
    if (entries.length === 0) {
      const message =
        state.logs.length === 0
          ? 'Belum ada log. Log openconnect dan pesan aplikasi akan muncul di sini.'
          : 'Tidak ada log untuk stream "' + state.logFilter + '".';
      consoleEl.replaceChildren(el('div', { class: 'log-empty', text: message }));
      return;
    }
    const fragment = document.createDocumentFragment();
    for (const entry of entries) fragment.appendChild(createLogRow(entry));
    consoleEl.replaceChildren(fragment);
    if (state.logAutoScroll) consoleEl.scrollTop = consoleEl.scrollHeight;
  }

  function appendLog(entry) {
    if (!entry) return;
    state.logs.push(entry);
    if (state.logs.length > MAX_LOGS) state.logs.shift();

    const consoleEl = $('log-console');
    if (logMatchesFilter(entry, state.logFilter)) {
      const empty = consoleEl.querySelector('.log-empty');
      if (empty) empty.remove();
      consoleEl.appendChild(createLogRow(entry));
      while (consoleEl.children.length > MAX_LOGS) consoleEl.firstElementChild.remove();
      if (state.logAutoScroll) consoleEl.scrollTop = consoleEl.scrollHeight;
    }

    if (state.activeTab !== 'logs') {
      state.unreadLogs = true;
      updateNavLogDot();
    }
  }

  async function reloadLogs() {
    try {
      const logs = await invoke('get_logs');
      state.logs = Array.isArray(logs) ? logs.slice(-MAX_LOGS) : [];
      state.unreadLogs = false;
      updateNavLogDot();
      renderLogs();
    } catch (err) {
      toast('error', 'Gagal memuat log: ' + errMessage(err));
    }
  }

  async function handleClearLogs() {
    try {
      await invoke('clear_logs');
      state.logs = [];
      state.unreadLogs = false;
      updateNavLogDot();
      renderLogs();
    } catch (err) {
      toast('error', 'Gagal membersihkan log: ' + errMessage(err));
    }
  }

  function setLogFilter(filter) {
    state.logFilter = ['all', 'app', 'stdout', 'stderr'].includes(filter) ? filter : 'all';
    document.querySelectorAll('#log-filters .seg').forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.filter === state.logFilter);
    });
    renderLogs();
  }

  /* ------------------------------------------------------------- event wiring */

  function bindEvents() {
    // Navigasi tab
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    // Dasbor
    $('dashboard-profile').addEventListener('change', (event) => {
      state.selectedProfileId = event.target.value;
      renderStatus();
    });

    // Daftar profil & editor
    $('btn-add-profile').addEventListener('click', () => openEditor(null));
    $('btn-open-import').addEventListener('click', openImportModal);
    $('btn-editor-back').addEventListener('click', closeEditor);
    $('btn-editor-cancel').addEventListener('click', closeEditor);
    $('profile-form').addEventListener('submit', handleProfileSubmit);

    // Allowlist global
    $('global-allowlist').addEventListener('input', scheduleAllowlistPreview);
    $('btn-allowlist-save').addEventListener('click', handleAllowlistSave);
    $('btn-allowlist-reload').addEventListener('click', handleAllowlistReload);

    // Modal hubungkan
    $('connect-form').addEventListener('submit', handleConnectSubmit);

    // Modal prompt / OTP
    $('prompt-form').addEventListener('submit', handlePromptSubmit);
    $('prompt-cancel').addEventListener('click', handlePromptCancel);

    // Modal impor
    $('btn-import-preview').addEventListener('click', handleImportPreview);
    $('btn-import-save').addEventListener('click', handleImportSave);
    $('btn-import-save-all').addEventListener('click', handleImportSaveAll);
    $('import-file').addEventListener('change', handleImportFile);
    $('import-content').addEventListener('input', () => {
      state.importConnection = null;
      invalidateImportPreview();
    });
    $('import-hint').addEventListener('input', invalidateImportPreview);
    $('import-export-password').addEventListener('input', invalidateImportPreview);

    // Modal konfirmasi
    $('confirm-ok').addEventListener('click', handleConfirmOk);
    $('confirm-cancel').addEventListener('click', closeConfirm);

    // Pembaruan aplikasi
    $('btn-check-update').addEventListener('click', handleCheckUpdateClick);
    $('update-close').addEventListener('click', closeUpdateModal);
    $('update-close-x').addEventListener('click', closeUpdateModal);
    $('update-recheck').addEventListener('click', () => checkForUpdate({ silent: false }));
    $('btn-install-update').addEventListener('click', handleInstallUpdate);

    // Modal elevasi Administrator saat aplikasi dibuka
    $('btn-elevation-run').addEventListener('click', handleElevationRun);
    $('btn-elevation-later').addEventListener('click', handleElevationLater);
    $('btn-elevation-exit').addEventListener('click', handleElevationExit);

    // Tutup modal lewat tombol ber-atribut data-close-modal
    document.querySelectorAll('[data-close-modal]').forEach((btn) => {
      btn.addEventListener('click', () => hideModal(btn.dataset.closeModal));
    });

    // Klik backdrop menutup modal non-prompt
    ['modal-connect', 'modal-import', 'modal-confirm', 'modal-update'].forEach((id) => {
      const backdrop = $(id);
      backdrop.addEventListener('mousedown', (event) => {
        if (event.target !== backdrop) return;
        if (id === 'modal-confirm') closeConfirm();
        else if (id === 'modal-update') closeUpdateModal();
        else hideModal(id);
      });
    });

    // Log
    $('log-filters').addEventListener('click', (event) => {
      const btn = event.target.closest('.seg');
      if (btn) setLogFilter(btn.dataset.filter);
    });
    $('log-autoscroll').addEventListener('change', (event) => {
      state.logAutoScroll = Boolean(event.target.checked);
      if (state.logAutoScroll) {
        const consoleEl = $('log-console');
        consoleEl.scrollTop = consoleEl.scrollHeight;
      }
    });
    $('btn-logs-clear').addEventListener('click', handleClearLogs);
    $('btn-logs-reload').addEventListener('click', reloadLogs);

    // Escape menutup modal yang dapat dibatalkan (bukan prompt verifikasi)
    document.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape') return;
      const promptOpen = isModalOpen('modal-prompt');
      if (isModalOpen('modal-confirm')) {
        closeConfirm();
      } else if (isModalOpen('modal-connect') && !state.connectBusy) {
        hideModal('modal-connect');
      } else if (isModalOpen('modal-update')) {
        closeUpdateModal();
      } else if (isModalOpen('modal-import')) {
        hideModal('modal-import');
      } else if (!promptOpen) {
        /* tidak ada yang ditutup */
      }
    });

    // Sinkronkan status saat jendela kembali fokus (mis. setelah dialog UAC).
    window.addEventListener('focus', () => {
      if (state.ready) syncFromBackend();
    });
  }

  /* ------------------------------------------------------------------- init */

  function onStatusEvent(status) {
    if (!state.ready) {
      pendingStatus = status;
      return;
    }
    applyStatus(status);
  }

  function onLogEvent(entry) {
    if (!state.ready) {
      pendingLogs.push(entry);
      return;
    }
    appendLog(entry);
  }

  function renderAll() {
    renderAppInfo();
    renderUpdateUI();
    renderProfileSelect();
    renderProfiles();
    renderStatus();
    renderAllowlistEditor();
    renderLogs();
    updateNavLogDot();
    syncPromptModal();
    $('nav-profile-count').textContent = String(state.profiles.length);
  }

  async function init() {
    bindEvents();

    if (!tauri || !tauri.core || !tauri.event) {
      state.ready = true;
      renderAll();
      return;
    }

    try {
      await tauri.event.listen('vpn-status', (event) => onStatusEvent(event.payload));
      await tauri.event.listen('vpn-log', (event) => onLogEvent(event.payload));
      await tauri.event.listen('update-progress', (event) => onUpdateProgressEvent(event.payload));
    } catch (err) {
      toast('error', 'Gagal mendaftarkan listener event: ' + errMessage(err));
    }

    try {
      const boot = await invoke('bootstrap');
      state.appInfo = boot.app_info || null;
      state.profiles = Array.isArray(boot.profiles) ? boot.profiles : [];
      state.logs = Array.isArray(boot.logs) ? boot.logs.slice(-MAX_LOGS) : [];
      state.status = boot.status || null;
      state.allowlist = normalizeAllowlist(boot.allowlist);
      state.lastShownError = boot.status && boot.status.last_error ? boot.status.last_error : null;
      state.lastWarningsKey = JSON.stringify((boot.status && boot.status.warnings) || []);
      state.ready = true;

      // Gabungkan log yang datang sebelum bootstrap selesai (tanpa duplikat).
      for (const entry of pendingLogs) {
        const duplicate = state.logs
          .slice(-100)
          .some(
            (existing) =>
              existing.timestamp_ms === entry.timestamp_ms &&
              existing.stream === entry.stream &&
              existing.line === entry.line,
          );
        if (!duplicate) state.logs.push(entry);
      }
      pendingLogs.length = 0;
      trimLogs();

      renderAll();

      if (pendingStatus) {
        const queued = pendingStatus;
        pendingStatus = null;
        applyStatus(queued);
      }
    } catch (err) {
      state.ready = true;
      pendingLogs.length = 0;
      pendingStatus = null;
      renderAll();
      toast('error', 'Gagal memuat data awal: ' + errMessage(err));
    }
    maybeShowElevationPrompt();
    if (tauri) checkForUpdate({ silent: true });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
