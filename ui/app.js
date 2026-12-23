/* ==========================================================================
   SplitForti — logika antarmuka pengguna
   Tidak memakai build step: cukup HTML/CSS/JS statis dengan global Tauri.
   Semua data dari backend dirender lewat textContent / createTextNode.
   ========================================================================== */

(function () {
  'use strict';

  const MAX_LOGS = 1000;
  const PROFILE_VIEW_STORAGE_KEY = 'splitforti.profileView';

  const TERMINAL_STREAMS = ['app', 'stdout', 'stderr'];

  const I18N = window.SplitFortiI18n || null;

  function t(key, params) {
    return I18N ? I18N.t(key, params) : key;
  }

  function tn(baseKey, count, params) {
    return I18N ? I18N.tn(baseKey, count, params) : baseKey;
  }

  function currentLang() {
    return I18N ? I18N.getLanguage() : 'en';
  }

  function localeTag() {
    return currentLang() === 'id' ? 'id-ID' : 'en-US';
  }

  const PHASE_KEYS = {
    disconnected: 'phase.disconnected',
    connecting: 'phase.connecting',
    connected: 'phase.connected',
    disconnecting: 'phase.disconnecting',
  };

  // Connection step keys; order matches the list in index.html
  // (step 0 "Preparing connection" completes when the connect command is accepted).
  const CONNECT_STEP_LABEL_KEYS = {
    prepare: 'step.prepare',
    starting: 'step.starting.label',
    authenticating: 'step.authenticating.label',
    tunnel: 'step.tunnel.label',
    applying_routes: 'step.applying_routes.label',
    ready: 'step.ready.label',
  };
  const CONNECT_STEP_HINT_KEYS = {
    starting: 'step.starting.hint',
    authenticating: 'step.authenticating.hint',
    tunnel: 'step.tunnel.hint',
    applying_routes: 'step.applying_routes.hint',
    ready: 'step.ready.hint',
  };
  const CONNECT_STEP_ORDER = ['starting', 'authenticating', 'tunnel', 'applying_routes', 'ready'];
  const CONNECT_STEP_TOTAL = 6;

  function stepLabel(step) {
    return t(CONNECT_STEP_LABEL_KEYS[step] || 'step.prepare');
  }

  function stepHint(step) {
    return t(CONNECT_STEP_HINT_KEYS[step] || 'step.starting.hint');
  }

  const UPDATE_PHASE_KEYS = {
    downloading: 'update.phase.downloading',
    verifying: 'update.phase.verifying',
    installing: 'update.phase.installing',
    restarting: 'update.phase.restarting',
  };

  function updatePhaseLabel(phase) {
    return t(UPDATE_PHASE_KEYS[phase] || 'update.phase.processing');
  }

  const PROTOCOL_LABEL = {
    fortinet: 'Fortinet',
    anyconnect: 'AnyConnect',
    nc: 'Juniper NC',
    gp: 'GlobalProtect',
    pulse: 'Pulse Secure',
    f5: 'F5 BIG-IP',
    array: 'Array Networks',
  };

  const FORMAT_KEYS = {
    'openfortivpn-config': 'format.openfortivpn-config',
    'openfortivpn-cli': 'format.openfortivpn-cli',
    'openconnect-config': 'format.openconnect-config',
    'openconnect-cli': 'format.openconnect-cli',
    'forticlient-xml': 'format.forticlient-xml',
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
    allowlistPreview: null,
    settings: {
      language: null,
      start_with_windows: false,
      start_minimized: false,
      auto_check_updates: true,
      close_to_tray: true,
      notifications_enabled: true,
      auto_reconnect: false,
      auto_connect: false,
      last_profile_id: null,
    },
    settingsSaving: false,
    settingsDirty: false,
    activeTab: 'dashboard',
    selectedProfileId: '',
    profileQuery: '',
    profileGroupFilter: '',
    profileTagFilter: '',
    profileSort: 'order',
    editorOpen: false,
    editorId: null,
    editorSaving: false,
    editorTotpHasSaved: false,
    editorTotpStored: false,
    editorTotpTest: null,
    editorTotpBusy: false,
    logFilter: 'all',
    logAutoScroll: true,
    logQuery: '',
    logsExportBusy: false,
    unreadLogs: false,
    diagnosticsPreview: null,
    diagnosticsMessage: null,
    diagnosticsBusy: false,
    diagnosticsExportBusy: false,
    networkDiagReport: null,
    networkDiagMessage: null,
    networkDiagBusy: false,
    networkDiagCopyBusy: false,
    allowlistTestResult: null,
    allowlistTestMessage: null,
    allowlistTestBusy: false,
    importFile: null,
    importPreview: null,
    importPreviewKey: null,
    importConnection: null,
    importSaving: false,
    backupFile: null,
    backupPreview: null,
    backupResult: null,
    backupBusy: false,
    backupExport: null,
    backupMessage: null,
    backupPreviewToken: 0,
    connectTargetId: null,
    connectBusy: false,
    promptKey: null,
    promptBusy: false,
    promptTotp: null,
    promptTotpKey: null,
    promptTotpBusy: false,
    lastShownError: null,
    lastWarningsKey: null,
    lastReconnectKey: null,
    elevationPromptShown: false,
    confirmOptions: null,
    lang: currentLang(),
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
  let pendingNotificationAction = null;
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
    return String(err == null ? t('error.unknown') : err);
  }

  async function invoke(command, args) {
    if (!tauri || !tauri.core || typeof tauri.core.invoke !== 'function') {
      throw new Error(t('error.tauriUnavailable'));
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

  function appendRichText(node, text) {
    const parts = String(text == null ? '' : text).split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
    for (const part of parts) {
      if (!part) continue;
      if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
        node.appendChild(el('strong', { text: part.slice(2, -2) }));
      } else if (part.startsWith('`') && part.endsWith('`') && part.length > 2) {
        node.appendChild(el('code', { text: part.slice(1, -1) }));
      } else {
        node.appendChild(document.createTextNode(part));
      }
    }
  }

  function setTranslatedText(node, key, params) {
    if (!node) return;
    node.replaceChildren();
    appendRichText(node, t(key, params));
  }

  function applyStaticTranslations() {
    document.querySelectorAll('[data-i18n]').forEach((node) => {
      if (node.dataset.busy === 'true') {
        node.dataset.idleText = t(node.dataset.i18n);
        return;
      }
      setTranslatedText(node, node.dataset.i18n);
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
      node.setAttribute('placeholder', t(node.dataset.i18nPlaceholder));
    });
    document.querySelectorAll('[data-i18n-aria-label]').forEach((node) => {
      node.setAttribute('aria-label', t(node.dataset.i18nAriaLabel));
    });
    document.querySelectorAll('[data-i18n-title]').forEach((node) => {
      node.setAttribute('title', t(node.dataset.i18nTitle));
    });
  }

  function updateLanguageSwitch() {
    document.querySelectorAll('#lang-switch .seg').forEach((btn) => {
      const active = btn.dataset.lang === state.lang;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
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
    return PHASE_KEYS[phase] ? t(PHASE_KEYS[phase]) : phase || t('phase.disconnected');
  }

  function normalizeReconnect(value) {
    if (!value || typeof value !== 'object') return null;
    if (!['waiting', 'trying', 'failed'].includes(value.phase)) return null;
    return value;
  }

  function reconnectParams(rec) {
    const attempt = Math.max(1, Number(rec.attempt) || 1);
    const max = Math.max(attempt, Number(rec.max_attempts) || attempt);
    const seconds = Math.max(0, Number(rec.delay_seconds) || 0);
    return { attempt, max, seconds };
  }

  function reconnectKey(rec) {
    if (!rec) return null;
    const p = reconnectParams(rec);
    const rawDelay = rec.delay_seconds == null ? '' : p.seconds;
    return [rec.phase, p.attempt, p.max, rawDelay].join('|');
  }

  function reconnectSidebarLabel(rec) {
    if (!rec) return '';
    const p = reconnectParams(rec);
    if (rec.phase === 'waiting') {
      return p.seconds > 0
        ? t('reconnect.sidebarWaiting', { seconds: p.seconds })
        : t('reconnect.sidebarWaitingNow');
    }
    if (rec.phase === 'failed') return t('reconnect.sidebarFailed');
    return t('reconnect.sidebarTrying');
  }

  function renderReconnectStatus(status, rec) {
    const box = $('status-reconnect');
    if (!box) return;
    if (!rec) {
      box.classList.add('hidden');
      box.removeAttribute('data-phase');
      box.replaceChildren();
      return;
    }
    const p = reconnectParams(rec);
    let title = t('reconnect.waitingTitle');
    let detail =
      p.seconds > 0
        ? t('reconnect.waitingDetail', { attempt: p.attempt, max: p.max, seconds: p.seconds })
        : t('reconnect.waitingNowDetail', { attempt: p.attempt, max: p.max });
    if (rec.phase === 'trying') {
      title = t('reconnect.tryingTitle');
      detail = t('reconnect.tryingDetail', { attempt: p.attempt, max: p.max });
    } else if (rec.phase === 'failed') {
      title = t('reconnect.failedTitle');
      detail = t('reconnect.failedDetail', { attempt: p.attempt, max: p.max });
    }
    const children = [el('div', { class: 'alert-title', text: title }), el('div', { text: detail })];
    if (rec.message && (!status || rec.message !== status.last_error)) {
      children.push(
        el('div', {
          class: 'reconnect-message',
          text: t('reconnect.lastError', { message: rec.message }),
        }),
      );
    }
    box.dataset.phase = rec.phase;
    box.classList.remove('hidden');
    box.replaceChildren(...children);
  }

  function protocolLabel(protocol) {
    return PROTOCOL_LABEL[protocol] || protocol || '—';
  }

  function formatLabel(format) {
    if (format && FORMAT_KEYS[format]) return t(FORMAT_KEYS[format]);
    return format || t('format.unknown');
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
      container.replaceChildren(el('span', { class: 'chip-empty', text: emptyText || t('common.noData') }));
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

  function normalizeSettings(value) {
    const src = value && typeof value === 'object' ? value : {};
    const rawLang = typeof src.language === 'string' ? src.language.trim().toLowerCase() : '';
    const language = rawLang === 'en' || rawLang === 'id' ? rawLang : null;
    const rawLastProfile =
      typeof src.last_profile_id === 'string' ? src.last_profile_id.trim() : '';
    const bool = (key, fallback) => (typeof src[key] === 'boolean' ? src[key] : fallback);
    return {
      language,
      start_with_windows: bool('start_with_windows', false),
      start_minimized: bool('start_minimized', false),
      auto_check_updates: bool('auto_check_updates', true),
      close_to_tray: bool('close_to_tray', true),
      notifications_enabled: bool('notifications_enabled', true),
      auto_reconnect: bool('auto_reconnect', false),
      auto_connect: bool('auto_connect', false),
      last_profile_id: rawLastProfile || null,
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
        'aria-label': t('toast.dismiss'),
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
      if (button.dataset.busy !== 'true') {
        button.dataset.idleText = button.dataset.i18n ? t(button.dataset.i18n) : button.textContent;
        button.dataset.busy = 'true';
      }
      button.disabled = true;
      button.classList.add('is-busy');
      if (busyText) button.textContent = busyText;
    } else {
      const idle = button.dataset.idleText || button.textContent;
      button.disabled = false;
      button.classList.remove('is-busy');
      button.textContent = idle;
      delete button.dataset.idleText;
      delete button.dataset.busy;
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
    button.textContent = t('connect.submit');
    delete button.dataset.idleText;
    delete button.dataset.busy;
  }

  function setConnectProgress(visible, text) {
    const progress = $('connect-progress');
    if (!progress) return;
    progress.textContent = visible ? text || t('connect.preflight') : '';
    progress.classList.toggle('hidden', !visible);
  }

  function renderConfirm() {
    const options = state.confirmOptions;
    if (!options) return;
    const title = options.titleKey ? t(options.titleKey, options.params) : options.title || t('confirm.title');
    const message = options.messageKey ? t(options.messageKey, options.params) : options.message || '';
    const confirmLabel = options.confirmLabelKey
      ? t(options.confirmLabelKey, options.params)
      : options.confirmLabel || t('confirm.ok');
    $('confirm-title').textContent = title;
    $('confirm-message').textContent = message;
    const ok = $('confirm-ok');
    ok.textContent = confirmLabel;
    ok.className = 'btn ' + (options.danger === false ? 'primary' : 'danger');
  }

  function openConfirm(options) {
    state.confirmOptions = options;
    renderConfirm();
    confirmAction = typeof options.onConfirm === 'function' ? options.onConfirm : null;
    openModal('modal-confirm', $('confirm-ok'));
  }

  function closeConfirm() {
    confirmAction = null;
    state.confirmOptions = null;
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
    setButtonBusy(runBtn, true, t('elevation.rerunning'));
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
    setButtonBusy(exitBtn, true, t('elevation.exiting'));
    try {
      await invoke('exit_app');
    } catch (err) {
      setButtonBusy(exitBtn, false);
      showElevationError(errMessage(err));
    }
  }

  async function handleBannerElevation(button) {
    setButtonBusy(button, true, t('elevation.rerunning'));
    try {
      await invoke('relaunch_as_admin');
    } catch (err) {
      setButtonBusy(button, false);
      toast('error', errMessage(err));
    }
  }

  /* -------------------------------------------------------------- navigation */

  function switchTab(tab) {
    const target = ['dashboard', 'profiles', 'allowlist', 'logs', 'settings'].includes(tab) ? tab : 'dashboard';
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
    if (target === 'profiles') {
      if (state.ready && !state.editorOpen) refreshProfiles();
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
      meta.appendChild(el('div', { class: 'meta-row' }, [el('span', { text: t('meta.loading') })]));
    } else {
      const versionValue = el('span', {
        class: 'meta-value',
        text: 'v' + info.version,
        title: t('meta.config') + ': ' + info.config_dir + '\n' + t('meta.runtime') + ': ' + info.runtime_dir,
      });
      meta.appendChild(el('div', { class: 'meta-row' }, [el('span', { text: t('meta.version') }), versionValue]));

      meta.appendChild(
        el('div', { class: 'meta-row' }, [
          el('span', { text: t('meta.administrator') }),
          el('span', {
            class: 'badge ' + (info.is_elevated ? 'ok' : 'err'),
            text: info.is_elevated ? t('meta.yes') : t('meta.no'),
          }),
        ]),
      );

      meta.appendChild(
        el('div', { class: 'meta-row' }, [
          el('span', { text: t('meta.sidecar') }),
          el('span', {
            class: 'badge ' + (info.resources_ready ? 'ok' : 'err'),
            text: info.resources_ready ? t('meta.ready') : t('meta.incomplete'),
            title: info.resources_dir || t('meta.resourcesMissingTitle'),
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
          el('span', { text: t('meta.credentials') }),
          el('span', {
            class: 'meta-value',
            text: info.credential_backend,
            title: info.credential_backend,
          }),
        ]),
      );

      if (!info.is_elevated) {
        items.push(t('banner.notElevated'));
      }
      if (!info.resources_ready) {
        level = 'error';
        items.push(
          t('banner.resourcesIncomplete') +
            ' ' +
            (info.resources_dir
              ? t('banner.checkedDir', { dir: info.resources_dir })
              : t('banner.resourceDirNotFound')),
        );
      }
    }

    if (!tauri) {
      level = 'error';
      items.unshift(t('banner.tauriUnavailable'));
    }

    const banner = $('global-banner');
    if (items.length > 0) {
      banner.className = 'banner' + (level === 'error' ? ' error' : '');
      const children = [
        el('strong', { text: level === 'error' ? t('banner.error') : t('banner.warning') }),
        ...items.map((text) => el('span', { text: text })),
      ];
      if (info && !info.is_elevated && tauri) {
        const elevateBtn = el('button', {
          type: 'button',
          class: 'btn primary',
          id: 'btn-banner-elevate',
          text: t('elevation.run'),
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
      toast('error', t('toast.loadAppInfoFailed', { err: errMessage(err) }));
    }
  }

  /* ---------------------------------------------------------------- setelan */

  const SETTINGS_BOOLEAN_FIELDS = [
    ['start_with_windows', 'settings-start-with-windows'],
    ['start_minimized', 'settings-start-minimized'],
    ['close_to_tray', 'settings-close-to-tray'],
    ['auto_check_updates', 'settings-auto-check-updates'],
    ['notifications_enabled', 'settings-notifications'],
    ['auto_connect', 'settings-auto-connect'],
    ['auto_reconnect', 'settings-auto-reconnect'],
  ];

  let settingsSaveChain = Promise.resolve();

  function enqueueSettingsSave(settings) {
    const payload = normalizeSettings(settings);
    const task = settingsSaveChain.then(() => invoke('set_settings', { settings: payload }));
    settingsSaveChain = task.then(
      () => undefined,
      () => undefined,
    );
    return task;
  }

  function renderSettingsLanguageField() {
    const select = $('settings-language');
    if (!select) return;
    const settings = normalizeSettings(state.settings);
    const target = settings.language || state.lang || 'en';
    if (select.value !== target) select.value = target;
  }

  function renderSettings() {
    renderSettingsLanguageField();
    const settings = normalizeSettings(state.settings);
    for (const [key, id] of SETTINGS_BOOLEAN_FIELDS) {
      const input = $(id);
      if (input) input.checked = Boolean(settings[key]);
    }
  }

  function collectSettingsForm() {
    const settings = normalizeSettings(state.settings);
    const select = $('settings-language');
    if (select && (select.value === 'en' || select.value === 'id')) {
      settings.language = select.value;
    } else if (!settings.language) {
      settings.language = state.lang || 'en';
    }
    for (const [key, id] of SETTINGS_BOOLEAN_FIELDS) {
      const input = $(id);
      if (input) settings[key] = Boolean(input.checked);
    }
    return settings;
  }

  async function persistLanguagePreference(lang, options) {
    const opts = options || {};
    const target = lang === 'id' ? 'id' : 'en';
    const settings = Object.assign({}, normalizeSettings(state.settings), { language: target });
    state.settings = settings;
    renderSettingsLanguageField();
    if (!tauri || !state.ready) return;
    try {
      const saved = normalizeSettings(await enqueueSettingsSave(settings));
      const current = normalizeSettings(state.settings);
      state.settings =
        current.language === saved.language
          ? saved
          : Object.assign({}, saved, { language: current.language });
      renderSettingsLanguageField();
      if (!state.settingsDirty) renderSettings();
    } catch (err) {
      if (!opts.silent) {
        toast('error', t('settings.saveFailed', { err: errMessage(err) }));
      }
    }
  }

  async function handleSettingsSave(event) {
    if (event) event.preventDefault();
    if (!tauri) {
      toast('error', t('error.tauriUnavailable'));
      return;
    }
    if (state.settingsSaving) return;

    const before = normalizeSettings(state.settings);
    const next = collectSettingsForm();
    const button = $('btn-settings-save');
    state.settingsSaving = true;
    setButtonBusy(button, true, t('settings.saving'));
    try {
      const saved = normalizeSettings(await enqueueSettingsSave(next));
      state.settings = saved;
      state.settingsDirty = false;
      renderSettings();

      const targetLang = saved.language || state.lang;
      if (targetLang !== state.lang) applyLanguage(targetLang);

      if (!before.auto_check_updates && saved.auto_check_updates && !state.update.info && !updateBusy()) {
        checkForUpdate({ silent: true });
      }
      toast('success', t('settings.saved'));
    } catch (err) {
      state.settingsDirty = true;
      toast('error', t('settings.saveFailed', { err: errMessage(err) }));
    } finally {
      state.settingsSaving = false;
      setButtonBusy(button, false);
    }
  }

  async function handleSettingsReload() {
    if (!tauri) {
      toast('error', t('error.tauriUnavailable'));
      return;
    }
    if (state.settingsSaving) return;
    try {
      await settingsSaveChain;
      const loaded = normalizeSettings(await invoke('get_settings'));
      state.settings = loaded;
      state.settingsDirty = false;
      renderSettings();

      const targetLang = loaded.language || state.lang;
      if (targetLang !== state.lang) applyLanguage(targetLang);
      toast('success', t('settings.reloaded'));
    } catch (err) {
      toast('error', t('settings.loadFailed', { err: errMessage(err) }));
    }
  }

  /* ------------------------------------------------------- backup / restore */

  function backupMode() {
    const select = $('backup-mode');
    return select && select.value === 'replace' ? 'replace' : 'merge';
  }

  function backupModeName(mode) {
    return t(mode === 'replace' ? 'backup.modeNameReplace' : 'backup.modeNameMerge');
  }

  function backupLanguageLabel(value) {
    const code = typeof value === 'string' ? value.trim().toLowerCase() : '';
    if (code === 'en' || code === 'id') return t('lang.' + code);
    return code || '-';
  }

  function setBackupMessage(kind, message) {
    state.backupMessage = message ? { kind: kind || 'error', message: String(message) } : null;
    renderBackupMessage();
  }

  function renderBackupMessage() {
    const node = $('backup-message');
    if (!node) return;
    const info = state.backupMessage;
    if (!info) {
      node.className = 'alert hidden';
      node.replaceChildren();
      return;
    }
    node.className = 'alert ' + (info.kind || 'error');
    node.textContent = info.message;
  }

  function renderBackupExportStatus() {
    const node = $('backup-export-status');
    if (!node) return;
    const exported = state.backupExport;
    if (!exported) {
      node.textContent = '';
      return;
    }
    node.textContent = exported.savedPath
      ? t('backup.exportedPath', { path: exported.savedPath })
      : t('backup.exported', { filename: exported.filename });
  }

  function renderBackupFileName() {
    const label = $('backup-file-name');
    if (!label) return;
    if (!state.backupFile) {
      label.textContent = t('backup.noFile');
      return;
    }
    label.textContent = t('backup.fileMeta', {
      name: state.backupFile.name,
      size: state.backupFile.size.toLocaleString(localeTag()),
    });
  }

  function updateBackupControls() {
    const busy = Boolean(state.backupBusy);
    const hasFile = Boolean(state.backupFile && typeof state.backupFile.content === 'string');
    const hasPreview = Boolean(state.backupPreview);
    const exportBtn = $('btn-backup-export');
    const previewBtn = $('btn-backup-preview');
    const importBtn = $('btn-backup-import');
    const fileInput = $('backup-file');
    const modeSelect = $('backup-mode');
    if (exportBtn && exportBtn.dataset.busy !== 'true') exportBtn.disabled = busy;
    if (previewBtn && previewBtn.dataset.busy !== 'true') previewBtn.disabled = busy || !hasFile;
    if (importBtn && importBtn.dataset.busy !== 'true') {
      importBtn.disabled = busy || !hasFile || !hasPreview;
    }
    if (fileInput) fileInput.disabled = busy;
    if (modeSelect) modeSelect.disabled = busy;
  }

  function renderBackupPreview(preview, mode) {
    const box = $('backup-preview');
    if (!box) return;
    const skipped = Array.isArray(preview.skipped) ? preview.skipped : [];
    const names = Array.isArray(preview.profile_names) ? preview.profile_names : [];
    const children = [
      el('div', { class: 'import-preview-head' }, [
        el('h4', { text: t('backup.previewTitle') }),
        el('span', { class: 'badge accent', text: backupModeName(mode) }),
      ]),
      el('p', {
        class: 'hint',
        text: t('backup.previewMeta', {
          version: preview.version,
          app: preview.app_version || '-',
        }),
      }),
      el('p', {
        text: t('backup.previewSummary', {
          added: Number(preview.added_profiles) || 0,
          updated: Number(preview.updated_profiles) || 0,
          routes: Number(preview.route_count) || 0,
          domains: Number(preview.domain_count) || 0,
          total: Number(preview.total_profiles_after) || 0,
        }),
      }),
      el('p', {
        class: 'hint',
        text: preview.has_settings
          ? t('backup.previewSettings', {
              language: backupLanguageLabel(preview.settings_language),
            })
          : t('backup.previewSettingsNone'),
      }),
    ];
    if (names.length > 0) {
      children.push(
        el('div', { class: 'import-section' }, [
          el('h5', { text: t('backup.previewProfiles') + ' (' + names.length + ')' }),
          el(
            'div',
            { class: 'chip-list' },
            names.map((name) => el('span', { class: 'chip', text: String(name) })),
          ),
        ]),
      );
    }
    if (skipped.length > 0) {
      children.push(
        el('div', { class: 'import-section' }, [
          el('h5', { text: t('backup.previewSkipped', { count: skipped.length }) }),
          el(
            'ul',
            { class: 'warning-list' },
            skipped.map((item) => el('li', { text: String(item) })),
          ),
        ]),
      );
    }
    box.replaceChildren(...children);
    box.classList.remove('hidden');
  }

  function renderBackupResult(result) {
    const box = $('backup-preview');
    if (!box) return;
    const skipped = Array.isArray(result.skipped) ? result.skipped : [];
    const files = Array.isArray(result.backup_files) ? result.backup_files : [];
    const children = [
      el('div', { class: 'import-preview-head' }, [
        el('h4', { text: t('backup.importResultTitle') }),
        el('span', { class: 'badge accent', text: backupModeName(result.mode) }),
      ]),
      el('p', {
        text: t('backup.importResult', {
          mode: backupModeName(result.mode),
          added: Number(result.added_profiles) || 0,
          updated: Number(result.updated_profiles) || 0,
          skipped: Number(result.skipped_count) || skipped.length,
          total: Number(result.total_profiles) || 0,
          routes: Number(result.route_count) || 0,
          domains: Number(result.domain_count) || 0,
        }),
      }),
      el('p', {
        class: 'hint',
        text: result.settings_applied
          ? t('backup.importSettingsApplied')
          : t('backup.importSettingsKept'),
      }),
    ];
    if (files.length > 0) {
      children.push(
        el('div', { class: 'import-section' }, [
          el('h5', { text: t('backup.importBackupFiles') }),
          el(
            'ul',
            { class: 'backup-file-list' },
            files.map((path) => el('li', { text: String(path) })),
          ),
        ]),
      );
    }
    if (skipped.length > 0) {
      children.push(
        el('div', { class: 'import-section' }, [
          el('h5', { text: t('backup.previewSkipped', { count: skipped.length }) }),
          el(
            'ul',
            { class: 'warning-list' },
            skipped.map((item) => el('li', { text: String(item) })),
          ),
        ]),
      );
    }
    box.replaceChildren(...children);
    box.classList.remove('hidden');
  }

  function renderBackupPreviewState() {
    const box = $('backup-preview');
    if (!box) return;
    if (state.backupPreview) {
      renderBackupPreview(state.backupPreview, backupMode());
      return;
    }
    if (state.backupResult) {
      renderBackupResult(state.backupResult);
      return;
    }
    box.classList.add('hidden');
    box.replaceChildren();
  }

  function renderBackupUI() {
    renderBackupFileName();
    renderBackupExportStatus();
    renderBackupMessage();
    renderBackupPreviewState();
    updateBackupControls();
  }

  function triggerBackupDownload(filename, content) {
    try {
      if (
        typeof Blob !== 'function' ||
        typeof URL === 'undefined' ||
        typeof URL.createObjectURL !== 'function'
      ) {
        return;
      }
      const blob = new Blob([content], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = el('a', { href: url, download: filename, class: 'hidden' });
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (_e) {
      /* Salinan di folder backups tetap tersedia. */
    }
  }

  async function handleBackupExport() {
    if (!tauri) {
      toast('error', t('error.tauriUnavailable'));
      return;
    }
    if (state.backupBusy) return;
    const button = $('btn-backup-export');
    state.backupBusy = true;
    state.backupExport = null;
    setBackupMessage(null, null);
    renderBackupExportStatus();
    setButtonBusy(button, true, t('backup.exporting'));
    updateBackupControls();
    try {
      const result = await invoke('export_backup');
      const filename = result && result.filename ? String(result.filename) : 'splitforti-backup.json';
      const savedPath = result && result.saved_path ? String(result.saved_path) : null;
      const content = result && typeof result.content === 'string' ? result.content : '';
      state.backupExport = { filename, savedPath };
      renderBackupExportStatus();
      if (content) triggerBackupDownload(filename, content);
      toast(
        'success',
        savedPath
          ? t('backup.exportedPath', { path: savedPath })
          : t('backup.exported', { filename }),
      );
    } catch (err) {
      const message = t('backup.exportFailed', { err: errMessage(err) });
      setBackupMessage('error', message);
      toast('error', message);
    } finally {
      state.backupBusy = false;
      setButtonBusy(button, false);
      updateBackupControls();
    }
  }

  async function previewBackup() {
    if (!tauri) {
      toast('error', t('error.tauriUnavailable'));
      return null;
    }
    const file = state.backupFile;
    if (!file || typeof file.content !== 'string') return null;
    if (state.backupBusy) return null;
    const mode = backupMode();
    const token = state.backupPreviewToken + 1;
    state.backupPreviewToken = token;
    const button = $('btn-backup-preview');
    state.backupBusy = true;
    state.backupPreview = null;
    state.backupResult = null;
    setBackupMessage(null, null);
    renderBackupPreviewState();
    setButtonBusy(button, true, t('backup.previewing'));
    updateBackupControls();
    try {
      const preview = await invoke('preview_backup', { content: file.content, mode });
      if (state.backupPreviewToken !== token) return null;
      state.backupPreview = preview;
      renderBackupPreviewState();
      return preview;
    } catch (err) {
      if (state.backupPreviewToken !== token) return null;
      state.backupPreview = null;
      const message = t('backup.invalidBackup', { err: errMessage(err) });
      setBackupMessage('error', message);
      toast('error', message);
      renderBackupPreviewState();
      return null;
    } finally {
      if (state.backupPreviewToken === token) {
        state.backupBusy = false;
        setButtonBusy(button, false);
        updateBackupControls();
      }
    }
  }

  async function handleBackupFile() {
    const input = $('backup-file');
    const file = input.files && input.files[0];
    if (!file) return;
    if (state.backupBusy) return;
    state.backupBusy = true;
    state.backupPreview = null;
    state.backupResult = null;
    state.backupFile = { name: file.name, size: file.size, content: null };
    setBackupMessage(null, null);
    renderBackupFileName();
    renderBackupPreviewState();
    updateBackupControls();
    try {
      const text = await file.text();
      state.backupFile = { name: file.name, size: file.size, content: text };
      state.backupBusy = false;
      await previewBackup();
    } catch (err) {
      state.backupBusy = false;
      const message = t('backup.fileReadFailed', { err: errMessage(err) });
      setBackupMessage('error', message);
      toast('error', message);
    } finally {
      input.value = '';
      state.backupBusy = false;
      updateBackupControls();
    }
  }

  async function handleBackupPreviewClick() {
    await previewBackup();
  }

  function handleBackupModeChange() {
    if (state.backupBusy) return;
    state.backupPreview = null;
    state.backupResult = null;
    state.backupPreviewToken += 1;
    setBackupMessage(null, null);
    renderBackupPreviewState();
    if (state.backupFile && typeof state.backupFile.content === 'string') {
      previewBackup();
    } else {
      updateBackupControls();
    }
  }

  async function refreshAfterBackupImport() {
    try {
      const [profiles, allowlist, settings] = await Promise.all([
        invoke('list_profiles'),
        invoke('get_allowlist'),
        invoke('get_settings'),
      ]);
      state.profiles = Array.isArray(profiles) ? profiles : [];
      state.allowlist = normalizeAllowlist(allowlist);
      state.settings = normalizeSettings(settings);
      state.settingsDirty = false;
      if (
        state.selectedProfileId &&
        !state.profiles.some((item) => item.profile.id === state.selectedProfileId)
      ) {
        state.selectedProfileId = state.profiles.length > 0 ? state.profiles[0].profile.id : '';
      }
      const targetLang = state.settings.language || state.lang;
      if (targetLang !== state.lang) {
        applyLanguage(targetLang);
      }
      renderAll();
      renderBackupUI();
      await syncFromBackend();
    } catch (err) {
      toast('error', t('toast.syncFailed', { err: errMessage(err) }));
    }
  }

  async function performBackupImport(mode) {
    const file = state.backupFile;
    if (!tauri || !file || typeof file.content !== 'string') return;
    if (state.backupBusy) return;
    const button = $('btn-backup-import');
    state.backupBusy = true;
    setBackupMessage(null, null);
    setButtonBusy(button, true, t('backup.importing'));
    updateBackupControls();
    try {
      const result = await invoke('import_backup', { content: file.content, mode });
      state.backupPreview = null;
      state.backupFile = null;
      state.backupResult = result;
      state.backupPreviewToken += 1;
      const input = $('backup-file');
      if (input) input.value = '';
      renderBackupFileName();
      renderBackupPreviewState();
      await refreshAfterBackupImport();
      toast(
        'success',
        t('backup.importToast', {
          added: Number(result.added_profiles) || 0,
          updated: Number(result.updated_profiles) || 0,
          skipped: Number(result.skipped_count) || 0,
        }),
      );
    } catch (err) {
      const message = t('backup.importFailed', { err: errMessage(err) });
      setBackupMessage('error', message);
      toast('error', message);
    } finally {
      state.backupBusy = false;
      setButtonBusy(button, false);
      updateBackupControls();
    }
  }

  async function handleBackupImportClick() {
    if (!tauri) {
      toast('error', t('error.tauriUnavailable'));
      return;
    }
    if (state.backupBusy || !state.backupFile || !state.backupPreview) return;
    const mode = backupMode();
    if (mode === 'replace') {
      openConfirm({
        titleKey: 'backup.replaceConfirmTitle',
        messageKey: 'backup.replaceConfirmMessage',
        confirmLabelKey: 'backup.replaceConfirm',
        danger: true,
        onConfirm: () => performBackupImport('replace'),
      });
      return;
    }
    await performBackupImport(mode);
  }

  /* --------------------------------------------------------------- pembaruan */

  function updateBusy() {
    return state.update.checking || state.update.installing || state.update.restartScheduled;
  }

  function updateModeLabel(mode) {
    if (mode === 'installer') return t('update.modeInstaller');
    if (mode === 'portable') return t('update.modePortable');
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
      return new Intl.DateTimeFormat(localeTag(), { dateStyle: 'long', timeStyle: 'short' }).format(date);
    } catch (_e) {
      return date.toLocaleString();
    }
  }

  function renderUpdateSidebar() {
    const button = $('btn-check-update');
    const note = $('update-note');
    if (!button) return;
    const u = state.update;
    let label = t('sidebar.updateCheck');
    let noteText = '';
    let noteKind = '';
    let disabled = false;

    if (!tauri) {
      label = t('update.sidebarUnavailable');
      noteText = t('update.sidebarRunApp');
      noteKind = 'error';
      disabled = true;
    } else if (u.restartScheduled) {
      label = t('update.restarting');
      noteText = t('update.sidebarRestartReady');
      noteKind = 'accent';
      disabled = true;
    } else if (u.installing) {
      label = t('update.sidebarInstalling');
      const phase = u.progress && u.progress.phase ? u.progress.phase : '';
      noteText = phase ? updatePhaseLabel(phase) : t('update.sidebarPreparing');
      noteKind = 'accent';
      disabled = true;
    } else if (u.checking) {
      label = t('update.sidebarChecking');
      noteText = t('update.sidebarContacting');
      disabled = true;
    } else if (u.info && u.info.has_update) {
      label = t('update.sidebarAvailable', { version: u.info.latest_version });
      noteText = t('update.sidebarAvailableNote');
      noteKind = 'accent';
    } else if (u.info && !u.info.has_update) {
      noteText = t('update.sidebarUpToDate');
    } else if (u.error) {
      noteText = t('update.sidebarErrorNote');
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
    warning.textContent = showWarning ? t('update.vpnWarning') : '';

    if (!info || !info.has_update || u.checking) {
      installBtn.classList.add('hidden');
      return;
    }
    installBtn.classList.remove('hidden');
    installBtn.disabled = updateBusy() || phase !== 'disconnected';
    installBtn.textContent = u.restartScheduled
      ? t('update.restarting')
      : u.installing
        ? t('update.processing')
        : t('update.install');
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
          el('span', { text: t('update.installedVersion') }),
          el('strong', { text: currentVersion ? 'v' + currentVersion : t('update.loading') }),
        ]),
        el('div', { class: 'update-summary-item' }, [
          el('span', { text: t('update.modeLabel') }),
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
        ? t('update.latestMessage', { version: info.current_version || '' })
        : '';
      latestEl.classList.toggle('hidden', !showLatest);
    }

    const available = $('update-available');
    const showAvailable = Boolean(info && info.has_update && !u.checking);
    if (available) available.classList.toggle('hidden', !showAvailable);
    if (showAvailable) {
      const versionEl = $('update-version');
      if (versionEl) versionEl.textContent = t('update.newVersion', { version: info.latest_version });
      const badgeEl = $('update-mode-badge');
      if (badgeEl) badgeEl.textContent = updateModeLabel(info.mode);
      const dateEl = $('update-date');
      if (dateEl) {
        const dateText = formatUpdateDate(info.date);
        dateEl.textContent = dateText ? t('update.released', { date: dateText }) : '';
        dateEl.classList.toggle('hidden', !dateText);
      }
      const notesEl = $('update-notes');
      if (notesEl) {
        notesEl.textContent = info.notes ? t('update.releaseNotes', { notes: info.notes }) : t('update.noNotes');
      }
    }

    const progressWrap = $('update-progress');
    const showProgress = Boolean((u.installing || u.restartScheduled) && u.progress);
    if (progressWrap) progressWrap.classList.toggle('hidden', !showProgress);
    if (showProgress) {
      const p = u.progress || {};
      const phase = String(p.phase || 'downloading');
      const label = updatePhaseLabel(phase);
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
        else if (downloaded > 0)
          detail = t('update.downloaded', { size: formatBytes(downloaded) });
      } else if (downloaded > 0) {
        detail = formatBytes(downloaded);
      }
      $('update-progress-detail').textContent = detail;
      progressWrap.classList.toggle('is-indeterminate', indeterminate);
    }

    const modeHint = $('update-mode-hint');
    if (modeHint) {
      const mode = info && info.mode;
      let hint = t('update.modeHint.default');
      if (mode === 'installer') {
        hint = t('update.modeHint.installer');
      } else if (mode === 'portable') {
        hint = t('update.modeHint.portable');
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
      recheck.textContent = u.checking ? t('update.sidebarChecking') : t('update.recheck');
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
          toast('info', t('update.toastAvailable', { version: info.latest_version }));
        } else {
          toast('success', t('update.toastUpToDate'));
        }
      }
    } catch (err) {
      u.error = errMessage(err);
      if (!opts.silent) toast('error', t('update.toastCheckFailed', { err: u.error }));
    } finally {
      u.checking = false;
      renderUpdateUI();
    }
  }

  function handleCheckUpdateClick() {
    if (!tauri) {
      toast('error', t('error.tauriUnavailable'));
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
      u.error = t('update.vpnWarning');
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
          portable ? t('update.toastPortableScheduled') : t('update.toastInstallerScheduled'),
        );
        window.setTimeout(async () => {
          try {
            await invoke('exit_app');
          } catch (err) {
            state.update.restartScheduled = false;
            state.update.error = t('update.exitFailed', { err: errMessage(err) });
            renderUpdateUI();
          }
        }, portable ? 800 : 0);
      } else {
        u.installing = false;
        u.progress = null;
        u.error = t('update.unknownOutcome', { outcome: String(outcome) });
        renderUpdateUI();
      }
    } catch (err) {
      u.installing = false;
      u.progress = null;
      u.error = errMessage(err);
      renderUpdateUI();
      toast('error', t('update.toastInstallFailed', { err: u.error }));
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
      toast('error', t('toast.syncFailed', { err: errMessage(err) }));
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
    const reconnecting = s ? normalizeReconnect(s.reconnect) : null;
    if (reconnecting) {
      document.title =
        reconnecting.phase === 'failed'
          ? t('title.reconnectFailed')
          : t('title.reconnecting');
    } else if (s && s.phase === 'connected' && s.active_profile_name) {
      document.title = t('title.connected', { name: s.active_profile_name });
    } else if (s && s.phase === 'connecting' && s.active_profile_name) {
      document.title = t('title.connecting', { name: s.active_profile_name });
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
    if (isReady) {
      title.textContent = stepLabel('ready');
      detail.textContent = (status && status.step_detail) || stepHint('ready');
    } else {
      const label = orderIndex >= 0 ? stepLabel(rawStep) : stepLabel('prepare');
      title.textContent =
        status && status.prompt
          ? t('status.waitingVerification')
          : t('status.stepCounter', { current: currentIndex + 1, total: CONNECT_STEP_TOTAL, label: label });
      detail.textContent = (status && status.step_detail) || stepHint(orderIndex >= 0 ? rawStep : 'starting');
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
        reconnect: null,
      };
    const phase = s.phase || 'disconnected';
    const label = phaseLabel(phase);
    const profileName = s.active_profile_name || 'VPN';
    const reconnect = normalizeReconnect(s.reconnect);

    // Sidebar
    $('sidebar-phase-dot').dataset.phase = reconnect
      ? reconnect.phase === 'failed'
        ? 'disconnected'
        : 'connecting'
      : phase;
    $('sidebar-phase-text').textContent = reconnect ? reconnectSidebarLabel(reconnect) : label;

    // Kartu status
    const card = $('status-card');
    card.dataset.phase = phase;
    if (reconnect) card.dataset.reconnect = reconnect.phase;
    else delete card.dataset.reconnect;
    const badge = $('phase-badge');
    badge.dataset.phase = phase;
    badge.textContent = label;

    let title = t('status.disconnected.title');
    let subtitle = t('status.disconnected.subtitle');
    if (reconnect && phase === 'disconnected') {
      const rp = reconnectParams(reconnect);
      if (reconnect.phase === 'waiting') {
        title = t('reconnect.waitingTitle');
        subtitle =
          rp.seconds > 0
            ? t('reconnect.waitingDetail', {
                attempt: rp.attempt,
                max: rp.max,
                seconds: rp.seconds,
              })
            : t('reconnect.waitingNowDetail', { attempt: rp.attempt, max: rp.max });
      } else if (reconnect.phase === 'failed') {
        title = t('reconnect.failedTitle');
        subtitle = t('reconnect.failedDetail', { attempt: rp.attempt, max: rp.max });
      } else {
        title = t('reconnect.tryingTitle');
        subtitle = t('reconnect.tryingDetail', { attempt: rp.attempt, max: rp.max });
      }
    } else if (phase === 'connecting') {
      const hint = s.step_detail || stepHint(s.step) || t('status.preparingConnection');
      title = t('status.connectingTitle', { name: profileName });
      subtitle = s.prompt ? t('status.promptWaiting') : hint;
    } else if (phase === 'connected') {
      title = t('status.connectedTitle', { name: profileName });
      subtitle = t('status.connectedSubtitle');
    } else if (phase === 'disconnecting') {
      title = t('status.disconnectingTitle');
      subtitle = t('status.disconnectingSubtitle');
    } else if (s.last_error) {
      subtitle = t('status.lastErrorSubtitle');
    }
    $('status-title').textContent = title;
    $('status-subtitle').textContent = subtitle;
    renderConnectionSteps(s, phase);
    renderReconnectStatus(s, reconnect);

    // Tombol aksi
    const actions = [];
    const selected = selectedProfileItem();
    if (phase === 'disconnected') {
      if (state.profiles.length === 0) {
        actions.push(
          el('button', {
            class: 'btn primary',
            type: 'button',
            text: t('status.addProfile'),
            onclick: () => openEditor(null),
          }),
        );
        actions.push(
          el('button', { class: 'btn ghost', type: 'button', text: t('status.importConfig'), onclick: openImportModal }),
        );
      } else {
        actions.push(
          el('button', {
            class: 'btn primary',
            type: 'button',
            text: t('connect.button'),
            disabled: !selected,
            onclick: () => {
              const item = selectedProfileItem();
              if (item) openConnectModal(item);
            },
          }),
        );
      }
      if (reconnect) {
        actions.push(
          el('button', {
            class: 'btn danger',
            type: 'button',
            text: t('reconnect.cancel'),
            onclick: doDisconnect,
          }),
        );
      }
    } else if (phase === 'connecting' || phase === 'connected') {
      actions.push(el('button', { class: 'btn danger', type: 'button', text: t('status.disconnect'), onclick: doDisconnect }));
    } else {
      actions.push(el('button', { class: 'btn danger', type: 'button', text: t('status.disconnectingButton'), disabled: true }));
    }
    actions.push(
      el('button', {
        class: 'btn ghost small',
        type: 'button',
        text: t('status.sync'),
        title: t('status.syncTitle'),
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
        el('div', { class: 'alert-title', text: t('status.errorTitle') }),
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
        el('div', { class: 'alert-title', text: t('status.warningsTitle', { count: warnings.length }) }),
        el('ul', { class: 'alert-list' }, warnings.map((w) => el('li', { text: w }))),
      );
    } else {
      warningBox.classList.add('hidden');
      warningBox.replaceChildren();
    }

    // Prompt inline
    const promptBox = $('status-prompt');
    if (s.prompt) {
      const kindLabel = s.prompt.kind === 'otp' ? 'OTP' : t('prompt.kindVerify');
      promptBox.classList.remove('hidden');
      promptBox.replaceChildren(
        el('div', {}, [el('strong', { text: kindLabel + ': ' }), document.createTextNode(s.prompt.message)]),
        el('div', { class: 'alert-actions' }, [
          el('button', {
            class: 'btn small',
            type: 'button',
            text: t('prompt.answerAction'),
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
    $('stat-routes-count').title = showSession
      ? t('dashboard.routesTooltipSession')
      : t('dashboard.routesTooltipGlobal');
    $('stat-domains-count').title = showSession
      ? t('dashboard.domainsTooltipSession')
      : t('dashboard.domainsTooltipGlobal');

    $('routes-list-title').textContent = showSession
      ? t('dashboard.routesTitleActive')
      : t('dashboard.routesTitleGlobal');
    $('domains-list-title').textContent = showSession
      ? t('dashboard.domainsTitleActive')
      : t('dashboard.domainsTitleGlobal');

    // Daftar detail
    renderChipList(
      $('dns-list'),
      s.dns_servers,
      'dns',
      phase === 'connected' ? t('dashboard.noDnsConnected') : t('dashboard.noActiveSession'),
    );
    renderChipList(
      $('routes-list'),
      routesShown,
      'route',
      showSession ? t('dashboard.noRoutesSession') : t('dashboard.noRoutesGlobal'),
    );
    renderChipList(
      $('domains-list'),
      domainsShown,
      'domain',
      showSession ? t('dashboard.noDomainsSession') : t('dashboard.noDomainsGlobal'),
    );

    // Profil aktif
    const info = $('active-profile-info');
    info.replaceChildren();
    if (s.active_profile_id || s.active_profile_name) {
      const match = state.profiles.find((item) => item.profile.id === s.active_profile_id);
      const profile = match ? match.profile : null;
      appendKv(info, t('kv.profile'), s.active_profile_name || '—');
      appendKv(info, t('kv.gateway'), profile ? profile.gateway : '—');
      appendKv(info, t('kv.username'), profile ? profile.username : '—');
      appendKv(info, t('kv.protocol'), profile ? protocolLabel(profile.protocol) : '—');
      appendKv(info, t('kv.phase'), label);
      appendKv(info, t('kv.profileId'), el('span', { class: 'chip', text: s.active_profile_id || '—' }));
    } else {
      appendKv(info, t('kv.status'), t('kv.noSession'));
      appendKv(info, t('kv.hint'), t('kv.hintConnect'));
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

    // Notifikasi dalam aplikasi untuk reconnect mengikuti preferensi notifikasi.
    const reconnect = normalizeReconnect(status.reconnect);
    const recKey = reconnectKey(reconnect);
    if (
      recKey &&
      recKey !== state.lastReconnectKey &&
      normalizeSettings(state.settings).notifications_enabled
    ) {
      const rp = reconnectParams(reconnect);
      if (reconnect.phase === 'waiting') {
        const params = { attempt: rp.attempt, max: rp.max, seconds: rp.seconds };
        toast(
          'warning',
          rp.seconds > 0
            ? t('reconnect.toastWaiting', params)
            : t('reconnect.toastWaitingNow', params),
        );
      } else if (reconnect.phase === 'failed') {
        toast('error', t('reconnect.toastFailed', { attempt: rp.attempt, max: rp.max }));
      }
    }
    state.lastReconnectKey = recKey;
  }

  function renderSessionViews() {
    renderProfileSelect();
    renderProfiles();
    renderStatus();
  }

  /* -------------------------------------------------------- prompt / OTP UI */

  function applyPromptTexts(prompt) {
    $('prompt-title').textContent = prompt.kind === 'otp' ? t('prompt.otpTitle') : t('prompt.verifyTitle');
    $('prompt-message').textContent = prompt.message || t('prompt.messageFallback');
    $('prompt-label').textContent = prompt.kind === 'otp' ? t('prompt.otpLabel') : t('prompt.answerLabel');
    $('prompt-input').placeholder = prompt.kind === 'otp' ? t('prompt.otpPlaceholder') : t('prompt.answerPlaceholder');
    renderPromptTotpHint();
  }

  function activeTotpProfileItem() {
    if (!state.status || !state.status.active_profile_id) return null;
    const activeId = state.status.active_profile_id;
    const item = state.profiles.find((entry) => entry.profile.id === activeId);
    if (!item || !item.has_saved_totp_secret || !item.profile || !item.profile.totp) return null;
    return item;
  }

  function renderPromptTotpHint() {
    const box = $('prompt-totp');
    const hint = $('prompt-totp-hint');
    if (!box || !hint) return;
    const totp = state.promptTotp;
    if (!totp) {
      hint.textContent = '';
      box.classList.add('hidden');
      return;
    }
    hint.textContent = t('prompt.totpFilled', {
      profile: totp.profileName,
      code: totp.code,
      seconds: totp.remaining_seconds,
    });
    box.classList.remove('hidden');
  }

  function resetPromptTotp() {
    state.promptTotp = null;
    state.promptTotpKey = null;
    state.promptTotpBusy = false;
    renderPromptTotpHint();
  }

  async function fetchPromptTotpCode(item, promptKey, fillInput) {
    const prompt = state.status ? state.status.prompt : null;
    if (!prompt || prompt.kind !== 'otp') return;
    const input = $('prompt-input');
    const fillButton = $('btn-prompt-totp-fill');
    state.promptTotpBusy = true;
    if (fillButton) fillButton.disabled = true;
    try {
      const code = await invoke('generate_totp_code', { profile_id: item.profile.id });
      if (state.promptKey !== promptKey) return;
      state.promptTotp = {
        code: code.code,
        digits: code.digits,
        period: code.period,
        remaining_seconds: code.remaining_seconds,
        profileName: item.profile.name,
      };
      if (fillInput && input && !input.value.trim()) {
        input.value = code.code;
      }
      renderPromptTotpHint();
    } catch (err) {
      if (state.promptKey === promptKey) {
        state.promptTotp = null;
        renderPromptTotpHint();
      }
    } finally {
      if (state.promptKey === promptKey) {
        state.promptTotpBusy = false;
        if (fillButton) fillButton.disabled = false;
      }
    }
  }

  function maybeAutoFillPromptTotp(promptKey, prompt) {
    if (prompt.kind !== 'otp') return;
    const item = activeTotpProfileItem();
    if (!item) return;
    if (state.promptTotpKey === promptKey) return;
    state.promptTotpKey = promptKey;
    fetchPromptTotpCode(item, promptKey, true);
  }

  async function handlePromptTotpRefresh() {
    const prompt = state.status ? state.status.prompt : null;
    if (!prompt || prompt.kind !== 'otp' || state.promptTotpBusy) return;
    const item = activeTotpProfileItem();
    if (!item) {
      state.promptTotp = null;
      renderPromptTotpHint();
      return;
    }
    const promptKey = state.promptKey;
    const input = $('prompt-input');
    const fillButton = $('btn-prompt-totp-fill');
    state.promptTotpBusy = true;
    setButtonBusy(fillButton, true, t('prompt.totpRefreshing'));
    try {
      const code = await invoke('generate_totp_code', { profile_id: item.profile.id });
      if (state.promptKey !== promptKey) return;
      state.promptTotp = {
        code: code.code,
        digits: code.digits,
        period: code.period,
        remaining_seconds: code.remaining_seconds,
        profileName: item.profile.name,
      };
      if (input) {
        input.value = code.code;
        input.focus();
      }
      renderPromptTotpHint();
    } catch (err) {
      toast('error', errMessage(err));
    } finally {
      if (state.promptKey === promptKey) {
        state.promptTotpBusy = false;
        setButtonBusy(fillButton, false);
      }
    }
  }

  function syncPromptModal() {
    const prompt = state.status ? state.status.prompt : null;
    const backdrop = $('modal-prompt');
    if (!prompt) {
      state.promptKey = null;
      resetPromptTotp();
      if (!backdrop.classList.contains('hidden')) hideModal('modal-prompt');
      return;
    }
    const key = String(prompt.kind) + '|' + String(prompt.message);
    const wasHidden = backdrop.classList.contains('hidden');
    if (state.promptKey !== key) {
      state.promptKey = key;
      resetPromptTotp();
      applyPromptTexts(prompt);
      $('prompt-input').value = '';
      maybeAutoFillPromptTotp(key, prompt);
    }
    if (wasHidden) openModal('modal-prompt', $('prompt-input'));
  }

  async function handlePromptSubmit(event) {
    event.preventDefault();
    if (state.promptBusy) return;
    const input = $('prompt-input');
    const code = input.value.trim();
    if (!code) {
      toast('warning', t('prompt.enterAnswer'));
      input.focus();
      return;
    }
    state.promptBusy = true;
    setButtonBusy($('prompt-submit'), true, t('prompt.sending'));
    try {
      await invoke('submit_otp', { code: code });
      input.value = '';
    } catch (err) {
      toast('error', errMessage(err));
      input.focus();
    } finally {
      state.promptBusy = false;
      setButtonBusy($('prompt-submit'), false, t('prompt.submit'));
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

  function renderConnectModalTexts() {
    const item = state.profiles.find((entry) => entry.profile.id === state.connectTargetId);
    if (!item) return;
    const p = item.profile;
    const allow = normalizeAllowlist(state.allowlist);
    const allowText =
      allow.routes.length + allow.domains.length > 0
        ? t('connect.allowSummary', { routes: allow.routes.length, domains: allow.domains.length })
        : t('connect.allowEmpty');
    const summaryNodes = [
      el('strong', { text: p.name }),
      el('span', {
        text:
          p.gateway +
          ' · ' +
          (p.username || t('connect.noUsername')) +
          ' · ' +
          protocolLabel(p.protocol),
      }),
      el('span', { text: allowText }),
    ];
    if (item.has_saved_totp_secret && p.totp) {
      summaryNodes.push(el('span', { text: t('connect.totpReady') }));
    }
    $('connect-profile-summary').replaceChildren(...summaryNodes);

    const password = $('connect-password');
    if (item.has_saved_password) {
      password.placeholder = t('connect.savedPlaceholder');
      $('connect-password-hint').textContent = t('connect.savedHint');
      $('connect-remember-hint').textContent = t('connect.savedRememberHint');
    } else {
      password.placeholder = t('connect.passwordPlaceholder');
      $('connect-password-hint').textContent = t('connect.noSavedHint');
      $('connect-remember-hint').textContent = t('connect.rememberHint');
    }
  }

  function openConnectModal(item) {
    const phase = state.status ? state.status.phase : 'disconnected';
    if (phase !== 'disconnected') {
      toast('info', t('connect.activeSession'));
      return;
    }
    state.connectTargetId = item.profile.id;
    const password = $('connect-password');
    password.value = '';
    $('connect-remember').checked = Boolean(item.has_saved_password);
    renderConnectModalTexts();
    if (state.connectBusy) {
      setButtonBusy($('connect-submit'), true, t('connect.preparing'));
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
      toast('error', t('connect.profileNotFound'));
      setConnectProgress(false);
      hideModal('modal-connect');
      return;
    }
    const password = $('connect-password').value;
    const remember = $('connect-remember').checked;
    if (!password && !item.has_saved_password) {
      toast('error', t('connect.passwordRequired'));
      $('connect-password').focus();
      return;
    }
    state.connectBusy = true;
    setButtonBusy($('connect-submit'), true, t('connect.preparing'));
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
      await refreshProfiles();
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
      toast('error', t('toast.loadProfilesFailed', { err: errMessage(err) }));
    }
    $('nav-profile-count').textContent = String(state.profiles.length);
    renderSessionViews();
  }

  function profileGroupOf(profile) {
    return profile && typeof profile.group === 'string' ? profile.group.trim() : '';
  }

  function profileTagsOf(profile) {
    if (!profile || !Array.isArray(profile.tags)) return [];
    const seen = new Set();
    const tags = [];
    for (const raw of profile.tags) {
      const tag = String(raw == null ? '' : raw).trim();
      if (!tag) continue;
      const key = tag.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      tags.push(tag);
    }
    return tags;
  }

  function loadProfileView() {
    try {
      const raw = window.localStorage.getItem(PROFILE_VIEW_STORAGE_KEY);
      if (!raw) return;
      const saved = JSON.parse(raw);
      if (!saved || typeof saved !== 'object') return;
      if (typeof saved.query === 'string') state.profileQuery = saved.query.slice(0, 200);
      if (typeof saved.group === 'string') state.profileGroupFilter = saved.group;
      if (typeof saved.tag === 'string') state.profileTagFilter = saved.tag;
      if (['order', 'name', 'last_used'].includes(saved.sort)) state.profileSort = saved.sort;
    } catch (_e) {
      /* localStorage dapat tidak tersedia */
    }
  }

  function persistProfileView() {
    try {
      window.localStorage.setItem(
        PROFILE_VIEW_STORAGE_KEY,
        JSON.stringify({
          query: state.profileQuery,
          group: state.profileGroupFilter,
          tag: state.profileTagFilter,
          sort: state.profileSort,
        }),
      );
    } catch (_e) {
      /* abaikan */
    }
  }

  function profileFacets() {
    const groups = new Map();
    const tags = new Map();
    for (const item of state.profiles || []) {
      const p = item && item.profile ? item.profile : null;
      if (!p) continue;
      const group = profileGroupOf(p);
      if (group) {
        const key = group.toLowerCase();
        if (!groups.has(key)) groups.set(key, group);
      }
      for (const tag of profileTagsOf(p)) {
        const key = tag.toLowerCase();
        if (!tags.has(key)) tags.set(key, tag);
      }
    }
    const sorted = (map) =>
      Array.from(map.values()).sort((a, b) =>
        a.localeCompare(b, localeTag(), { sensitivity: 'base', numeric: true }),
      );
    return { groups: sorted(groups), tags: sorted(tags) };
  }

  function fillProfileFacetSelect(select, allKey, values, currentValue) {
    if (!select) return '';
    const current = typeof currentValue === 'string' ? currentValue.trim() : '';
    const matched = values.find((value) => value.toLowerCase() === current.toLowerCase()) || '';
    select.replaceChildren(
      el('option', { value: '', text: t(allKey) }),
      ...values.map((value) => el('option', { value: value, text: value })),
    );
    select.value = matched;
    return matched;
  }

  function profileMatchesSearch(profile, query) {
    if (!query) return true;
    const haystack = [
      profile.name,
      profile.gateway,
      profile.username,
      profileGroupOf(profile),
      profile.authgroup,
      profile.protocol,
      protocolLabel(profile.protocol),
      profileTagsOf(profile).join(' '),
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
    return haystack.includes(query);
  }

  function visibleProfiles() {
    const query = state.profileQuery.trim().toLowerCase();
    const groupFilter = state.profileGroupFilter.trim().toLowerCase();
    const tagFilter = state.profileTagFilter.trim().toLowerCase();
    const nameCompare = (a, b) =>
      String(a.name || '').localeCompare(String(b.name || ''), localeTag(), {
        sensitivity: 'base',
        numeric: true,
      });
    const items = (state.profiles || []).filter((item) => {
      const p = item && item.profile ? item.profile : null;
      if (!p) return false;
      if (groupFilter && profileGroupOf(p).toLowerCase() !== groupFilter) return false;
      if (
        tagFilter &&
        !profileTagsOf(p).some((tag) => tag.toLowerCase() === tagFilter)
      ) {
        return false;
      }
      return profileMatchesSearch(p, query);
    });
    items.sort((a, b) => {
      const pa = a.profile;
      const pb = b.profile;
      if (state.profileSort === 'name') {
        return (
          nameCompare(pa, pb) ||
          (Number(pa.order) || 0) - (Number(pb.order) || 0) ||
          String(pa.id).localeCompare(String(pb.id))
        );
      }
      if (state.profileSort === 'last_used') {
        const ua =
          typeof pa.last_used_at === 'number' && pa.last_used_at > 0 ? pa.last_used_at : -1;
        const ub =
          typeof pb.last_used_at === 'number' && pb.last_used_at > 0 ? pb.last_used_at : -1;
        return ub - ua || nameCompare(pa, pb) || String(pa.id).localeCompare(String(pb.id));
      }
      return (
        (Number(pa.order) || 0) - (Number(pb.order) || 0) ||
        nameCompare(pa, pb) ||
        String(pa.id).localeCompare(String(pb.id))
      );
    });
    return items;
  }

  function clearProfileFilters() {
    state.profileQuery = '';
    state.profileGroupFilter = '';
    state.profileTagFilter = '';
    persistProfileView();
    const search = $('profile-search');
    if (search) search.value = '';
    renderProfiles();
  }

  function renderProfiles() {
    const container = $('profiles-list');
    const total = state.profiles.length;
    $('nav-profile-count').textContent = String(total);

    const toolbar = $('profile-toolbar');
    const summary = $('profile-result-summary');

    if (total === 0) {
      if (toolbar) toolbar.classList.add('hidden');
      if (summary) {
        summary.textContent = '';
        summary.classList.add('hidden');
      }
      container.replaceChildren(
        el('div', { class: 'empty-state' }, [
          el('h3', { text: t('profiles.emptyTitle') }),
          el('p', { text: t('profiles.emptyBody') }),
          el('div', { class: 'empty-actions' }, [
            el('button', {
              class: 'btn primary',
              type: 'button',
              text: t('profiles.add'),
              onclick: () => openEditor(null),
            }),
            el('button', {
              class: 'btn ghost',
              type: 'button',
              text: t('profiles.import'),
              onclick: openImportModal,
            }),
          ]),
        ]),
      );
      return;
    }

    if (toolbar) toolbar.classList.remove('hidden');
    const facets = profileFacets();
    const nextGroup = fillProfileFacetSelect(
      $('profile-filter-group'),
      'profiles.allGroups',
      facets.groups,
      state.profileGroupFilter,
    );
    const nextTag = fillProfileFacetSelect(
      $('profile-filter-tag'),
      'profiles.allTags',
      facets.tags,
      state.profileTagFilter,
    );
    if (nextGroup !== state.profileGroupFilter || nextTag !== state.profileTagFilter) {
      state.profileGroupFilter = nextGroup;
      state.profileTagFilter = nextTag;
      persistProfileView();
    }
    const sortSelect = $('profile-sort');
    if (sortSelect) sortSelect.value = state.profileSort;
    const searchInput = $('profile-search');
    if (searchInput && document.activeElement !== searchInput) {
      searchInput.value = state.profileQuery;
    }

    const visible = visibleProfiles();
    const filterActive = Boolean(
      state.profileQuery.trim() || state.profileGroupFilter || state.profileTagFilter,
    );
    if (summary) {
      if (filterActive) {
        summary.textContent = t('profiles.filteredSummary', {
          shown: visible.length,
          total: total,
        });
        summary.classList.remove('hidden');
      } else {
        summary.textContent = '';
        summary.classList.add('hidden');
      }
    }

    if (visible.length === 0) {
      container.replaceChildren(
        el('div', { class: 'empty-state' }, [
          el('h3', { text: t('profiles.noMatchTitle') }),
          el('p', { text: t('profiles.noMatchBody') }),
          el('div', { class: 'empty-actions' }, [
            el('button', {
              class: 'btn ghost',
              type: 'button',
              text: t('profiles.clearFilters'),
              onclick: clearProfileFilters,
            }),
          ]),
        ]),
      );
      return;
    }

    const phase = state.status ? state.status.phase : 'disconnected';
    const activeId = state.status ? state.status.active_profile_id : null;
    const busy = phase !== 'disconnected';

    const fragment = document.createDocumentFragment();
    for (const item of visible) {
      const p = item.profile;
      const isActive = activeId === p.id && phase !== 'disconnected';
      const group = profileGroupOf(p);
      const tags = profileTagsOf(p);

      const titleRow = [
        el('span', { class: 'profile-name', text: p.name }),
        el('span', { class: 'badge accent', text: protocolLabel(p.protocol) }),
        item.has_saved_password
          ? el('span', { class: 'badge ok', text: t('profiles.savedPassword') })
          : el('span', { class: 'badge neutral', text: t('profiles.noSavedPassword') }),
      ];
      if (item.has_saved_totp_secret && p.totp) {
        titleRow.push(el('span', { class: 'badge ok', text: t('profiles.savedTotp') }));
      } else if (p.totp) {
        titleRow.push(el('span', { class: 'badge warn', text: t('profiles.totpSecretMissing') }));
      }
      if (isActive) titleRow.push(el('span', { class: 'badge ok', text: phaseLabel(phase) }));

      const totpSummary = p.totp
        ? [p.totp.issuer, p.totp.account]
            .filter(Boolean)
            .concat(
              t('profiles.totpSummary', {
                digits: p.totp.digits,
                period: p.totp.period,
              }),
            )
            .join(' · ')
        : null;

      const metaRow = [
        metaPair('Gateway', p.gateway || '-'),
        metaPair('Username', p.username || '-'),
        metaPair('MTU', String(p.mtu)),
        p.no_dtls ? metaPair('DTLS', t('profiles.dtlsOff')) : null,
        p.server_cert ? metaPair(t('field.cert'), t('profiles.certPresent')) : null,
        p.authgroup ? metaPair(t('profiles.authGroup'), p.authgroup) : null,
        totpSummary ? metaPair(t('profiles.totpLabel'), totpSummary) : null,
        group ? metaPair(t('profiles.group'), group) : null,
        tags.length ? metaPair(t('profiles.tags'), tags.join(', ')) : null,
        p.last_used_at ? metaPair(t('profiles.lastUsed'), formatUpdateDate(p.last_used_at)) : null,
        p.order ? metaPair(t('profiles.order'), String(p.order)) : null,
      ].filter(Boolean);

      const allowRow = [];
      const globalAllow = normalizeAllowlist(state.allowlist);
      if (globalAllow.routes.length === 0 && globalAllow.domains.length === 0) {
        allowRow.push(el('span', { class: 'chip-empty', text: t('profiles.allowEmpty') }));
      } else {
        allowRow.push(el('span', { class: 'chip', text: t('profiles.allowShared') }));
        allowRow.push(
          el('span', { class: 'chip route', text: tn('profiles.routesCount', globalAllow.routes.length) }),
        );
        allowRow.push(
          el('span', { class: 'chip domain', text: tn('profiles.domainsCount', globalAllow.domains.length) }),
        );
      }

      const actions = [
        el('button', {
          class: 'btn primary small',
          type: 'button',
          text: t('profiles.connect'),
          disabled: busy,
          title: busy ? t('profiles.disconnectFirst') : t('profiles.connectTitle'),
          onclick: () => openConnectModal(item),
        }),
        el('button', {
          class: 'btn ghost small',
          type: 'button',
          text: t('common.edit'),
          onclick: () => openEditor(item),
        }),
        el('button', {
          class: 'btn ghost small',
          type: 'button',
          text: t('common.duplicate'),
          onclick: () => confirmDuplicateProfile(item),
        }),
        el('button', {
          class: 'btn ghost small',
          type: 'button',
          text: t('common.delete'),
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

  function confirmDuplicateProfile(item) {
    openConfirm({
      titleKey: 'profiles.duplicateTitle',
      messageKey: 'profiles.duplicateMessage',
      params: { name: item.profile.name },
      confirmLabelKey: 'profiles.duplicateConfirm',
      danger: false,
      onConfirm: async () => {
        const copy = await invoke('duplicate_profile', { id: item.profile.id });
        await refreshProfiles();
        toast('success', t('profiles.duplicated', { name: copy.profile.name }));
      },
    });
  }

  function confirmDeleteProfile(item) {
    openConfirm({
      titleKey: 'profiles.deleteTitle',
      messageKey: 'profiles.deleteMessage',
      params: { name: item.profile.name },
      confirmLabelKey: 'profiles.deleteConfirm',
      danger: true,
      onConfirm: async () => {
        await invoke('delete_profile', { id: item.profile.id });
        if (state.editorId === item.profile.id) closeEditor();
        await refreshProfiles();
        toast('success', t('profiles.deleted', { name: item.profile.name }));
      },
    });
  }

  function setTotpDigitsValue(digits) {
    const select = $('pf-totp-digits');
    const value = String(digits || 6);
    const exists = Array.from(select.options).some((option) => option.value === value);
    if (!exists) {
      const option = document.createElement('option');
      option.value = value;
      option.textContent = value;
      select.appendChild(option);
    }
    select.value = value;
  }

  function resetTotpEditorFields() {
    $('pf-totp-enabled').checked = false;
    $('pf-totp-secret').value = '';
    $('pf-totp-issuer').value = '';
    $('pf-totp-account').value = '';
    setTotpDigitsValue(6);
    $('pf-totp-period').value = '30';
  }

  function renderEditorTotpTestResult() {
    const node = $('totp-test-result');
    if (!node) return;
    if (!state.editorTotpTest) {
      node.textContent = '';
      node.classList.add('hidden');
      return;
    }
    const result = state.editorTotpTest;
    node.textContent = t('totp.testResult', {
      code: result.code,
      seconds: result.remaining_seconds,
    });
    node.classList.remove('hidden');
  }

  function renderEditorTotpTexts() {
    const hasSaved = state.editorTotpHasSaved;
    const secret = $('pf-totp-secret');
    if (secret) {
      secret.placeholder = hasSaved ? t('totp.secretSavedPlaceholder') : t('totp.secretPlaceholder');
    }
    const hint = $('pf-totp-secret-hint');
    if (hint) {
      hint.textContent = hasSaved ? t('totp.secretSavedHint') : t('totp.secretHint');
    }
  }

  function syncTotpEditorUI() {
    const enabled = $('pf-totp-enabled').checked;
    const hasSaved = state.editorTotpHasSaved;
    const stored = state.editorTotpStored;
    $('pf-totp-fields').classList.toggle('hidden', !enabled);

    const status = $('pf-totp-status');
    if (enabled && hasSaved) {
      status.className = 'badge ok';
      status.textContent = t('totp.statusActive');
    } else if (enabled) {
      status.className = 'badge warn';
      status.textContent = t('totp.statusNeedsSecret');
    } else if (hasSaved || stored) {
      status.className = 'badge warn';
      status.textContent = t('totp.statusDisabledWillRemove');
    } else {
      status.className = 'badge neutral';
      status.textContent = t('totp.statusNotConfigured');
    }

    const testButton = $('btn-totp-test');
    const removeButton = $('btn-totp-remove');
    testButton.disabled = state.editorTotpBusy || !state.editorId || !hasSaved;
    removeButton.disabled = state.editorTotpBusy || (!hasSaved && !stored && !enabled);
    renderEditorTotpTestResult();
  }

  function updateEditorSavedTotpItem(saved) {
    const index = state.profiles.findIndex((entry) => entry.profile.id === saved.profile.id);
    if (index >= 0) state.profiles[index] = saved;
    state.editorTotpHasSaved = Boolean(saved.has_saved_totp_secret);
    state.editorTotpStored = Boolean(saved.profile && saved.profile.totp);
  }

  async function handleEditorTotpTest() {
    if (state.editorTotpBusy || !state.editorId) return;
    const item = state.profiles.find((entry) => entry.profile.id === state.editorId);
    if (!item || !item.has_saved_totp_secret) {
      syncTotpEditorUI();
      return;
    }
    const button = $('btn-totp-test');
    state.editorTotpBusy = true;
    state.editorTotpTest = null;
    setButtonBusy(button, true, t('totp.testing'));
    syncTotpEditorUI();
    try {
      const result = await invoke('generate_totp_code', { profile_id: state.editorId });
      state.editorTotpTest = result;
    } catch (err) {
      state.editorTotpTest = null;
      toast('error', errMessage(err));
    } finally {
      state.editorTotpBusy = false;
      setButtonBusy(button, false);
      syncTotpEditorUI();
    }
  }

  async function handleEditorTotpRemove() {
    if (state.editorTotpBusy) return;
    const hasStored = state.editorTotpHasSaved || state.editorTotpStored;
    if (hasStored && state.editorId) {
      const button = $('btn-totp-remove');
      state.editorTotpBusy = true;
      setButtonBusy(button, true, t('totp.removing'));
      syncTotpEditorUI();
      try {
        const saved = await invoke('remove_profile_totp', { profile_id: state.editorId });
        updateEditorSavedTotpItem(saved);
        resetTotpEditorFields();
        state.editorTotpTest = null;
        renderEditorTotpTexts();
        renderProfiles();
        toast('success', t('totp.removedToast'));
      } catch (err) {
        toast('error', errMessage(err));
      } finally {
        state.editorTotpBusy = false;
        setButtonBusy(button, false);
        syncTotpEditorUI();
      }
      return;
    }
    resetTotpEditorFields();
    state.editorTotpTest = null;
    renderEditorTotpTexts();
    syncTotpEditorUI();
  }

  function renderEditorTexts(item) {
    const p = item ? item.profile : null;
    const hasSaved = Boolean(item && item.has_saved_password);

    $('editor-title').textContent = p ? t('editor.editTitle') : t('editor.addTitle');
    $('editor-subtitle').textContent = p
      ? t('editor.subtitleEdit', { name: p.name })
      : t('editor.subtitleAdd');

    const password = $('pf-password');
    password.placeholder = hasSaved
      ? t('editor.passwordSavedPlaceholder')
      : t('editor.passwordPlaceholder');
    $('pf-password-hint').textContent = p
      ? hasSaved
        ? t('editor.passwordSavedHint')
        : t('editor.passwordNoSavedHint')
      : t('editor.passwordHint');
    renderEditorTotpTexts();
    syncTotpEditorUI();
  }

  function openEditor(item) {
    state.editorOpen = true;
    state.editorId = item ? item.profile.id : null;
    const p = item ? item.profile : null;
    state.editorTotpHasSaved = Boolean(item && item.has_saved_totp_secret);
    state.editorTotpStored = Boolean(p && p.totp);
    state.editorTotpTest = null;
    state.editorTotpBusy = false;

    renderEditorTexts(item);

    $('pf-name').value = p ? p.name : '';
    $('pf-protocol').value = p ? p.protocol : 'fortinet';
    $('pf-gateway').value = p ? p.gateway : '';
    $('pf-username').value = p ? p.username : '';

    $('pf-password').value = '';

    const totp = p && p.totp ? p.totp : null;
    $('pf-totp-enabled').checked = Boolean(totp);
    $('pf-totp-secret').value = '';
    $('pf-totp-issuer').value = totp && totp.issuer ? totp.issuer : '';
    $('pf-totp-account').value = totp && totp.account ? totp.account : '';
    setTotpDigitsValue(totp ? totp.digits : 6);
    $('pf-totp-period').value = totp ? String(totp.period) : '30';
    syncTotpEditorUI();

    $('pf-cert').value = p && p.server_cert ? p.server_cert : '';
    $('pf-authgroup').value = p && p.authgroup ? p.authgroup : '';
    $('pf-group').value = p ? profileGroupOf(p) : '';
    $('pf-tags').value = p ? profileTagsOf(p).join(', ') : '';
    $('pf-order').value = p && p.order ? String(p.order) : '';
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
    state.editorTotpTest = null;
    state.editorTotpHasSaved = false;
    state.editorTotpStored = false;
    state.editorTotpBusy = false;
    $('profile-editor-panel').classList.add('hidden');
    $('profiles-list-panel').classList.remove('hidden');
  }

  function renderAllowlistPreview(preview, targetId) {
    const target = targetId || 'global-allowlist-preview';
    const container = $(target);
    container.replaceChildren();
    const routes = (preview && preview.routes) || [];
    const domains = (preview && preview.domains) || [];
    const errors = (preview && preview.errors) || [];
    if (target === 'global-allowlist-preview') {
      state.allowlistPreview = { routes: routes.slice(), domains: domains.slice(), errors: errors.slice() };
    }

    const summary = el('div', { class: 'preview-stat-row' }, [
      el('span', { class: 'badge accent', text: tn('allowlist.routesBadge', routes.length) }),
      el('span', { class: 'badge ok', text: tn('allowlist.domainsBadge', domains.length) }),
      errors.length > 0
        ? el('span', { class: 'badge err', text: tn('allowlist.errorsBadge', errors.length) })
        : el('span', { class: 'badge neutral', text: t('allowlist.valid') }),
    ]);
    container.appendChild(summary);

    if (errors.length > 0) {
      container.appendChild(
        el('div', { class: 'preview-section' }, [
          el('div', { class: 'preview-section-title' }, [
            el('span', { text: t('allowlist.errors') }),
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
        el('span', { class: 'chip-empty', text: t('allowlist.previewEmpty') }),
      );
      return;
    }

    container.appendChild(
      el('div', { class: 'preview-section' }, [
        el('div', { class: 'preview-section-title' }, [
          el('span', { text: t('allowlist.routesSection') }),
          el('span', { text: String(routes.length) }),
        ]),
        routes.length > 0
          ? el(
              'div',
              { class: 'chip-list' },
              routes.map((route) => el('span', { class: 'chip route', text: route })),
            )
          : el('span', { class: 'chip-empty', text: t('allowlist.noRoutes') }),
      ]),
    );

    container.appendChild(
      el('div', { class: 'preview-section' }, [
        el('div', { class: 'preview-section-title' }, [
          el('span', { text: t('allowlist.domainsSection') }),
          el('span', { text: String(domains.length) }),
        ]),
        domains.length > 0
          ? el(
              'div',
              { class: 'chip-list' },
              domains.map((domain) => el('span', { class: 'chip domain', text: domain })),
            )
          : el('span', { class: 'chip-empty', text: t('allowlist.noDomains') }),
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
      toast('error', t('toast.loadAllowlistFailed', { err: errMessage(err) }));
      return state.allowlist;
    }
    updateAllowlistNavCount();
    if (updateTextarea) renderAllowlistEditor();
    return state.allowlist;
  }

  async function handleAllowlistReload() {
    const allow = await refreshAllowlist(true);
    renderSessionViews();
    toast(
      'info',
      t('allowlist.reloaded', { routes: allow.routes.length, domains: allow.domains.length }),
    );
  }

  async function handleAllowlistSave() {
    const text = $('global-allowlist').value;
    const preview = await runAllowlistPreviewNow();
    if (preview && preview.errors && preview.errors.length > 0) {
      toast('error', t('allowlist.invalid', { error: preview.errors[0] }));
      $('global-allowlist').focus();
      return;
    }
    const saveButton = $('btn-allowlist-save');
    setButtonBusy(saveButton, true, t('allowlist.saving'));
    try {
      const saved = await invoke('set_allowlist', { text: text });
      state.allowlist = normalizeAllowlist(saved);
      renderAllowlistEditor();
      renderSessionViews();
      toast(
        'success',
        t('allowlist.saved', {
          routes: state.allowlist.routes.length,
          domains: state.allowlist.domains.length,
        }),
      );
    } catch (err) {
      toast('error', errMessage(err));
    } finally {
      setButtonBusy(saveButton, false, t('allowlist.save'));
    }
  }

  async function handleProfileSubmit(event) {
    event.preventDefault();
    if (state.editorSaving) return;

    const mtuRaw = Number.parseInt($('pf-mtu').value, 10);
    if (!Number.isFinite(mtuRaw) || mtuRaw < 576 || mtuRaw > 1500) {
      toast('error', t('editor.mtuError'));
      $('pf-mtu').focus();
      return;
    }

    const orderRaw = $('pf-order').value.trim();
    const order = orderRaw === '' ? 0 : Number(orderRaw);
    if (!Number.isInteger(order) || order < 0) {
      toast('error', t('editor.orderError'));
      $('pf-order').focus();
      return;
    }

    const cert = $('pf-cert').value.trim();
    const authgroup = $('pf-authgroup').value.trim();
    const group = $('pf-group').value.trim();
    const tags = $('pf-tags')
      .value.split(',')
      .map((tag) => tag.trim())
      .filter(Boolean);
    const existing = state.editorId
      ? state.profiles.find((entry) => entry.profile.id === state.editorId)
      : null;

    let totp = null;
    let totpSecret = null;
    if ($('pf-totp-enabled').checked) {
      const digits = Number.parseInt($('pf-totp-digits').value, 10);
      const period = Number.parseInt($('pf-totp-period').value, 10);
      if (!Number.isFinite(period) || period < 15 || period > 300) {
        toast('error', t('totp.periodError'));
        $('pf-totp-period').focus();
        return;
      }
      const secret = $('pf-totp-secret').value.trim();
      if (!secret && !state.editorTotpHasSaved) {
        toast('error', t('totp.secretRequired'));
        $('pf-totp-secret').focus();
        return;
      }
      const issuer = $('pf-totp-issuer').value.trim();
      const account = $('pf-totp-account').value.trim();
      totp = {
        issuer: issuer ? issuer : null,
        account: account ? account : null,
        digits: Number.isFinite(digits) ? digits : 6,
        period: period,
      };
      if (secret) totpSecret = secret;
    }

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
      group: group ? group : null,
      tags: tags,
      order: order,
      last_used_at: existing && existing.profile.last_used_at ? existing.profile.last_used_at : null,
      totp: totp,
    };
    const password = $('pf-password').value;
    const savePassword = $('pf-save-password').checked;
    const wasEditing = Boolean(state.editorId);

    state.editorSaving = true;
    setButtonBusy($('btn-editor-save'), true, t('editor.saving'));
    try {
      await invoke('save_profile', {
        profile: profile,
        password: password ? password : null,
        save_password: Boolean(savePassword),
        totp_secret: totpSecret,
      });
      $('pf-password').value = '';
      $('pf-totp-secret').value = '';
      toast('success', wasEditing ? t('editor.toastUpdated') : t('editor.toastCreated'));
      closeEditor();
      await refreshProfiles();
    } catch (err) {
      toast('error', errMessage(err));
    } finally {
      state.editorSaving = false;
      setButtonBusy($('btn-editor-save'), false, t('editor.save'));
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

  function renderImportFileName() {
    const label = $('import-file-name');
    if (!label) return;
    if (!state.importFile) {
      label.textContent = t('import.noFile');
      return;
    }
    label.textContent =
      state.importFile.name + ' (' + state.importFile.size.toLocaleString(localeTag()) + ' byte)';
  }

  function openImportModal() {
    $('import-content').value = '';
    $('import-hint').value = '';
    $('import-export-password').value = '';
    state.importConnection = null;
    state.importFile = null;
    renderImportFileName();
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
      state.importFile = { name: file.name, size: file.size };
      renderImportFileName();
      invalidateImportPreview();
    } catch (err) {
      toast('error', t('import.fileReadFailed', { err: errMessage(err) }));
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
      el('h4', { text: t('import.previewHead') }),
      el('span', { class: 'badge accent', text: formatLabel(preview.format) }),
    ]);

    const kv = el('dl', { class: 'kv' }, [
      ...kvPair(t('import.kvName'), p.name || '—'),
      ...kvPair(t('field.protocol'), protocolLabel(p.protocol)),
      ...kvPair(t('field.gateway'), p.gateway || '—'),
      ...kvPair(t('field.username'), p.username || '—'),
      ...kvPair(t('import.kvCert'), p.server_cert || '—'),
      ...kvPair(t('profiles.authGroup'), p.authgroup || '—'),
      ...kvPair(t('import.kvNoDtls'), p.no_dtls ? t('meta.yes') : t('meta.no')),
      ...kvPair('MTU', String(p.mtu)),
    ]);

    const passwordBox = preview.has_password
      ? el('div', {
          class: 'password-found',
          text:
            preview.format === 'forticlient-xml'
              ? t('import.passwordFoundXml')
              : t('import.passwordFound'),
        })
      : el('div', {
          class: 'password-none',
          text: t('import.passwordNone'),
        });

    const sections = [
      head,
      el('div', { class: 'import-section' }, [el('h5', { text: t('import.sectionSummary') }), kv]),
      el('div', { class: 'import-section' }, [el('h5', { text: t('import.sectionCredentials') }), passwordBox]),
      importAllowSection(
        t('import.sectionRoutes'),
        p.split_routes,
        'route',
        t('import.noRoutesHint'),
      ),
      importAllowSection(
        t('import.sectionDomains'),
        p.internal_domains,
        'domain',
        t('import.noDomainsHint'),
      ),
    ];

    const options = Array.isArray(preview.options) ? preview.options : [];
    if (options.length > 1) {
      const select = el(
        'select',
        { id: 'import-connection' },
        options.map((opt) => {
          const parts = [
            opt.name || t('import.connectionName', { index: Number(opt.index) + 1 }),
            opt.gateway || '—',
          ];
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
        el('label', { for: 'import-connection', text: t('import.connectionSelect', { count: options.length }) }),
        select,
      ]));
      setImportBulkVisible(true, t('import.saveAllCount', { count: options.length }));
      $('btn-import-save-all').disabled = false;
    } else {
      setImportBulkVisible(false);
    }

    if (warnings.length > 0) {
      sections.push(
        el('div', { class: 'import-section' }, [
          el('h5', { text: t('import.warningsTitle', { count: warnings.length }) }),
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
          el('span', { text: t('import.savePasswordCheckbox') }),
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
      toast('warning', t('import.emptyContent'));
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
    setButtonBusy($('btn-import-preview'), true, t('import.processing'));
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
      setButtonBusy($('btn-import-preview'), false, t('import.preview'));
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
      toast('warning', t('import.previewFirst'));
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
    setButtonBusy(saveButton, true, t('editor.saving'));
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
      let message = t('import.importedOne', {
        name: result.item.profile.name,
        format: formatLabel(result.format),
      });
      if (result.has_password_imported) message += t('import.passwordSavedSuffix');
      toast('success', message);
      if (Array.isArray(result.warnings) && result.warnings.length > 0) {
        toast('warning', t('import.finishedWarnings', { count: result.warnings.length }));
      }
    } catch (err) {
      toast('error', errMessage(err));
    } finally {
      state.importSaving = false;
      setButtonBusy(saveButton, false, t('import.saveProfile'));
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
      toast('warning', t('import.previewFirstAll'));
      return;
    }
    const saveBox = $('import-save-password');
    const savePassword = Boolean(saveBox && saveBox.checked && !saveBox.disabled);
    const bulkButton = $('btn-import-save-all');
    const saveButton = $('btn-import-save');
    state.importSaving = true;
    saveButton.disabled = true;
    setButtonBusy(bulkButton, true, t('import.importing'));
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
      let message = t('import.importedAll', {
        count: result.items.length,
        format: formatLabel(result.format),
      });
      if (result.passwords_imported > 0) {
        message += t('import.passwordsSavedBulk', { count: result.passwords_imported });
      }
      toast('success', message);
      const warnings = Array.isArray(result.warnings) ? result.warnings : [];
      for (const warning of warnings.slice(0, 2)) toast('warning', warning);
      if (warnings.length > 2) {
        toast('warning', t('import.moreWarnings', { count: warnings.length - 2 }));
      }
    } catch (err) {
      toast('error', errMessage(err));
    } finally {
      state.importSaving = false;
      setButtonBusy(bulkButton, false, t('import.saveAll'));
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

  function logMatchesFilter(entry, filter, query) {
    if (filter !== 'all' && entry.stream !== filter) return false;
    const needle = String(query || '').trim().toLowerCase();
    if (!needle) return true;
    return (
      String(entry.line || '').toLowerCase().includes(needle) ||
      String(entry.stream || '').toLowerCase().includes(needle)
    );
  }

  function updateLogPauseState() {
    const hint = $('log-paused');
    if (hint) hint.classList.toggle('hidden', Boolean(state.logAutoScroll));
  }

  function updateLogCount() {
    const node = $('log-count');
    if (!node) return;
    const consoleEl = $('log-console');
    const shown = consoleEl ? consoleEl.querySelectorAll('.log-row').length : 0;
    node.textContent = t('logs.count', { shown, total: state.logs.length });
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
    if (!consoleEl) return;
    const query = state.logQuery.trim();
    const entries = state.logs.filter((entry) =>
      logMatchesFilter(entry, state.logFilter, query),
    );
    const previousScroll = consoleEl.scrollTop;
    if (entries.length === 0) {
      const message =
        state.logs.length === 0
          ? t('logs.empty')
          : query
            ? t('logs.emptySearch', { query })
            : t('logs.emptyFilter', { filter: state.logFilter });
      consoleEl.replaceChildren(el('div', { class: 'log-empty', text: message }));
      updateLogCount();
      updateLogPauseState();
      return;
    }
    const fragment = document.createDocumentFragment();
    for (const entry of entries) fragment.appendChild(createLogRow(entry));
    consoleEl.replaceChildren(fragment);
    if (state.logAutoScroll) consoleEl.scrollTop = consoleEl.scrollHeight;
    else consoleEl.scrollTop = previousScroll;
    updateLogCount();
    updateLogPauseState();
  }

  function appendLog(entry) {
    if (!entry) return;
    state.logs.push(entry);
    if (state.logs.length > MAX_LOGS) state.logs.shift();

    const consoleEl = $('log-console');
    if (consoleEl && logMatchesFilter(entry, state.logFilter, state.logQuery.trim())) {
      const empty = consoleEl.querySelector('.log-empty');
      if (empty) empty.remove();
      consoleEl.appendChild(createLogRow(entry));
      while (consoleEl.children.length > MAX_LOGS) consoleEl.firstElementChild.remove();
      if (state.logAutoScroll) consoleEl.scrollTop = consoleEl.scrollHeight;
    }
    updateLogCount();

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
      toast('error', t('toast.loadLogsFailed', { err: errMessage(err) }));
    }
  }

  async function handleClearLogs() {
    try {
      await invoke('clear_logs');
      state.logs = [];
      state.unreadLogs = false;
      state.diagnosticsPreview = null;
      state.diagnosticsMessage = null;
      updateNavLogDot();
      renderLogs();
      renderDiagnosticsUI();
    } catch (err) {
      toast('error', t('toast.clearLogsFailed', { err: errMessage(err) }));
    }
  }

  function setLogFilter(filter) {
    state.logFilter = ['all', 'app', 'stdout', 'stderr'].includes(filter) ? filter : 'all';
    document.querySelectorAll('#log-filters .seg').forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.filter === state.logFilter);
    });
    renderLogs();
  }

  async function handleExportLogs() {
    if (!tauri) {
      toast('error', t('error.tauriUnavailable'));
      return;
    }
    if (state.logsExportBusy) return;
    const button = $('btn-logs-export');
    state.logsExportBusy = true;
    setButtonBusy(button, true, t('logs.exporting'));
    try {
      const result = await invoke('export_logs', {
        stream: state.logFilter,
        query: state.logQuery.trim() || null,
      });
      if (!result) return;
      const filename = result.filename ? String(result.filename) : 'splitforti-logs.txt';
      const savedPath = result.saved_path ? String(result.saved_path) : null;
      toast(
        'success',
        savedPath
          ? t('logs.exportedPath', { path: savedPath })
          : t('logs.exported', { filename }),
      );
    } catch (err) {
      toast('error', t('logs.exportFailed', { err: errMessage(err) }));
    } finally {
      state.logsExportBusy = false;
      setButtonBusy(button, false);
    }
  }

  /* ------------------------------------------------------------ diagnostics */

  const DIAGNOSTICS_SECTION_KEYS = {
    application: 'diagnostics.sectionApplication',
    connection: 'diagnostics.sectionConnection',
    adapter: 'diagnostics.sectionAdapter',
    routes: 'diagnostics.sectionRoutes',
    nrpt: 'diagnostics.sectionNrpt',
    allowlist: 'diagnostics.sectionAllowlist',
    network: 'diagnostics.sectionNetwork',
    logs: 'diagnostics.sectionLogs',
  };

  function diagnosticsSectionLabel(id) {
    return t(DIAGNOSTICS_SECTION_KEYS[id] || 'diagnostics.sectionUnknown');
  }

  function setDiagnosticsMessage(kind, message) {
    state.diagnosticsMessage = message ? { kind: kind || 'error', message: String(message) } : null;
    renderDiagnosticsMessage();
  }

  function renderDiagnosticsMessage() {
    const node = $('diagnostics-message');
    if (!node) return;
    const info = state.diagnosticsMessage;
    if (!info) {
      node.className = 'alert hidden';
      node.replaceChildren();
      return;
    }
    node.className = 'alert ' + (info.kind || 'error');
    node.textContent = info.message;
  }

  function renderDiagnosticsPreview() {
    const box = $('diagnostics-preview');
    if (!box) return;
    const summary = state.diagnosticsPreview;
    if (!summary) {
      box.classList.add('hidden');
      box.replaceChildren();
      return;
    }
    const sections = Array.isArray(summary.sections) ? summary.sections : [];
    const stat = (labelKey, value) =>
      el('div', { class: 'diagnostics-stat' }, [
        el('span', { class: 'diagnostics-stat-label', text: t(labelKey) }),
        el('strong', {
          text: value === null || value === undefined || value === '' ? t('diagnostics.none') : String(value),
        }),
      ]);
    const children = [
      el('div', { class: 'import-preview-head' }, [
        el('h4', { text: t('diagnostics.summaryTitle') }),
        el('span', {
          class: 'badge accent',
          text: t('diagnostics.distributionMode', {
            mode: String(summary.distribution_mode || 'unknown'),
          }),
        }),
      ]),
      el('p', {
        class: 'hint',
        text: t('diagnostics.redactionNote', {
          count: Number(summary.redaction_count) || 0,
        }),
      }),
      el('div', { class: 'diagnostics-grid' }, [
        stat('diagnostics.appVersion', summary.app_version),
        stat('diagnostics.connectionPhase', summary.connection_phase),
        stat('diagnostics.activeProfile', summary.active_profile),
        stat('diagnostics.interface', summary.interface),
        stat('diagnostics.assignedIp', summary.assigned_ip),
        stat('diagnostics.routes', Number(summary.route_count) || 0),
        stat('diagnostics.nrptDomains', Number(summary.nrpt_domain_count) || 0),
        stat('diagnostics.dnsServers', Number(summary.dns_count) || 0),
        stat(
          'diagnostics.allowlist',
          t('diagnostics.allowlistValue', {
            routes: Number(summary.allowlist_route_count) || 0,
            domains: Number(summary.allowlist_domain_count) || 0,
          }),
        ),
        stat('diagnostics.logEntries', Number(summary.log_entries) || 0),
        stat(
          'diagnostics.systemProbe',
          summary.system_probe_available
            ? t('diagnostics.available')
            : t('diagnostics.unavailable'),
        ),
        stat('diagnostics.sectionsCount', sections.length),
      ]),
    ];
    if (sections.length > 0) {
      children.push(
        el('div', { class: 'import-section' }, [
          el('h5', { text: t('diagnostics.sections') }),
          el(
            'ul',
            { class: 'backup-file-list' },
            sections.map((section) =>
              el('li', {
                text: t('diagnostics.sectionItem', {
                  section: diagnosticsSectionLabel(section.id),
                  lines: Number(section.line_count) || 0,
                  bytes: Number(section.byte_count) || 0,
                }),
              }),
            ),
          ),
        ]),
      );
    }
    box.replaceChildren(...children);
    box.classList.remove('hidden');
  }

  function updateDiagnosticsControls() {
    const busy = Boolean(state.diagnosticsBusy || state.diagnosticsExportBusy);
    const previewBtn = $('btn-diagnostics-preview');
    const exportBtn = $('btn-diagnostics-export');
    if (previewBtn && previewBtn.dataset.busy !== 'true') previewBtn.disabled = busy;
    if (exportBtn && exportBtn.dataset.busy !== 'true') {
      exportBtn.disabled = busy || !state.diagnosticsPreview;
    }
  }

  function renderDiagnosticsUI() {
    renderDiagnosticsMessage();
    renderDiagnosticsPreview();
    updateDiagnosticsControls();
  }

  async function handlePreviewDiagnostics() {
    if (!tauri) {
      toast('error', t('error.tauriUnavailable'));
      return;
    }
    if (state.diagnosticsBusy || state.diagnosticsExportBusy) return;
    const button = $('btn-diagnostics-preview');
    state.diagnosticsBusy = true;
    setDiagnosticsMessage(null, null);
    setButtonBusy(button, true, t('diagnostics.previewing'));
    updateDiagnosticsControls();
    try {
      const summary = await invoke('preview_diagnostics');
      state.diagnosticsPreview = summary || null;
      renderDiagnosticsPreview();
    } catch (err) {
      state.diagnosticsPreview = null;
      const message = t('diagnostics.previewFailed', { err: errMessage(err) });
      setDiagnosticsMessage('error', message);
      toast('error', message);
      renderDiagnosticsPreview();
    } finally {
      state.diagnosticsBusy = false;
      setButtonBusy(button, false);
      updateDiagnosticsControls();
    }
  }

  async function handleExportDiagnostics() {
    if (!tauri) {
      toast('error', t('error.tauriUnavailable'));
      return;
    }
    if (state.diagnosticsBusy || state.diagnosticsExportBusy) return;
    if (!state.diagnosticsPreview) {
      await handlePreviewDiagnostics();
      if (!state.diagnosticsPreview) return;
    }
    const button = $('btn-diagnostics-export');
    state.diagnosticsExportBusy = true;
    setDiagnosticsMessage(null, null);
    setButtonBusy(button, true, t('diagnostics.exporting'));
    updateDiagnosticsControls();
    try {
      const result = await invoke('export_diagnostics');
      if (!result) return;
      const filename = result.filename ? String(result.filename) : 'splitforti-diagnostics.txt';
      const savedPath = result.saved_path ? String(result.saved_path) : null;
      if (result.summary) {
        state.diagnosticsPreview = result.summary;
        renderDiagnosticsPreview();
      }
      const message = savedPath
        ? t('diagnostics.exportedPath', { path: savedPath })
        : t('diagnostics.exported', { filename });
      setDiagnosticsMessage('success', message);
      toast('success', message);
    } catch (err) {
      const message = t('diagnostics.exportFailed', { err: errMessage(err) });
      setDiagnosticsMessage('error', message);
      toast('error', message);
    } finally {
      state.diagnosticsExportBusy = false;
      setButtonBusy(button, false);
      updateDiagnosticsControls();
    }
  }

  /* -------------------------------------------------- network diagnostics */

  const NETWORK_CHECK_LABEL_KEYS = {
    gateway_tcp: 'networkDiag.checkGatewayTcp',
    vpn_adapter: 'networkDiag.checkVpnAdapter',
    route_to_host: 'networkDiag.checkRouteToHost',
    nrpt_dns: 'networkDiag.checkNrptDns',
    domain_resolution: 'networkDiag.checkDomainResolution',
  };

  const NETWORK_STATUS_KEYS = {
    ok: 'networkDiag.statusOk',
    info: 'networkDiag.statusInfo',
    warning: 'networkDiag.statusWarning',
    error: 'networkDiag.statusError',
    timeout: 'networkDiag.statusTimeout',
    skipped: 'networkDiag.statusSkipped',
    unavailable: 'networkDiag.statusUnavailable',
  };

  const NETWORK_STATUS_BADGES = {
    ok: 'ok',
    info: 'accent',
    warning: 'warn',
    error: 'err',
    timeout: 'warn',
    skipped: 'neutral',
    unavailable: 'err',
  };

  const NETWORK_CODE_KEYS = {
    not_configured: 'networkDiag.codeNotConfigured',
    invalid_gateway: 'networkDiag.codeInvalidGateway',
    timeout: 'networkDiag.codeTimeout',
    resolution_failed: 'networkDiag.codeResolutionFailed',
    connected: 'networkDiag.codeConnected',
    connection_failed: 'networkDiag.codeConnectionFailed',
    probe_failed: 'networkDiag.codeProbeFailed',
    adapter_missing_connected: 'networkDiag.codeAdapterMissingConnected',
    adapter_not_found: 'networkDiag.codeAdapterNotFound',
    adapter_up: 'networkDiag.codeAdapterUp',
    adapter_down: 'networkDiag.codeAdapterDown',
    invalid_target: 'networkDiag.codeInvalidTarget',
    no_target: 'networkDiag.codeNoTarget',
    unresolved: 'networkDiag.codeUnresolved',
    no_ipv4: 'networkDiag.codeNoIpv4',
    route_not_found: 'networkDiag.codeRouteNotFound',
    route_vpn: 'networkDiag.codeRouteVpn',
    route_physical: 'networkDiag.codeRoutePhysical',
    nrpt_none: 'networkDiag.codeNrptNone',
    nrpt_missing_allowlist: 'networkDiag.codeNrptMissing',
    nrpt_partial: 'networkDiag.codeNrptPartial',
    nrpt_rules: 'networkDiag.codeNrptRules',
    ip_literal: 'networkDiag.codeIpLiteral',
    resolved: 'networkDiag.codeResolved',
    unavailable: 'networkDiag.codeUnavailable',
  };

  const PROXY_SUMMARY_KEYS = {
    local_proxy: 'networkDiag.proxyLocal',
    proxy_configured: 'networkDiag.proxyPresent',
    check_failed: 'networkDiag.proxyCheckFailed',
    none: 'networkDiag.proxyNone',
  };

  const PROXY_ENTRY_KEYS = {
    configured: 'networkDiag.proxyEntryConfigured',
    direct: 'networkDiag.proxyEntryDirect',
    disabled: 'networkDiag.proxyEntryDisabled',
    incomplete: 'networkDiag.proxyEntryIncomplete',
    timeout: 'networkDiag.proxyEntryTimeout',
    error: 'networkDiag.proxyEntryError',
    unavailable: 'networkDiag.proxyEntryUnavailable',
  };

  const ALLOWLIST_KIND_KEYS = {
    ipv4: 'networkDiag.kindIpv4',
    domain: 'networkDiag.kindDomain',
    unknown: 'networkDiag.kindUnknown',
  };

  const ALLOWLIST_MATCH_KEYS = {
    route: 'networkDiag.matchRoute',
    domain_exact: 'networkDiag.matchDomainExact',
    domain_suffix: 'networkDiag.matchDomainSuffix',
    none: 'networkDiag.matchNone',
  };

  const ALLOWLIST_DECISION_SHORT_KEYS = {
    tunnel: 'networkDiag.decisionTunnelShort',
    nrpt_dns: 'networkDiag.decisionNrptShort',
    direct: 'networkDiag.decisionDirectShort',
  };

  const ALLOWLIST_DECISION_KEYS = {
    tunnel: 'networkDiag.decisionTunnel',
    nrpt_dns: 'networkDiag.decisionNrpt',
    direct: 'networkDiag.decisionDirect',
  };

  function networkStatusBadge(status) {
    return NETWORK_STATUS_BADGES[status] || 'neutral';
  }

  function proxyEntryBadge(code) {
    if (code === 'direct' || code === 'disabled') return 'ok';
    if (code === 'configured') return 'accent';
    if (code === 'incomplete' || code === 'timeout') return 'warn';
    return 'err';
  }

  function setNetworkDiagMessage(kind, message) {
    state.networkDiagMessage = message ? { kind: kind || 'error', message: String(message) } : null;
    renderNetworkDiagMessage();
  }

  function renderNetworkDiagMessage() {
    const node = $('network-diag-message');
    if (!node) return;
    const info = state.networkDiagMessage;
    if (!info) {
      node.className = 'alert hidden';
      node.replaceChildren();
      return;
    }
    node.className = 'alert ' + (info.kind || 'error');
    node.textContent = info.message;
  }

  function setAllowlistTestMessage(kind, message) {
    state.allowlistTestMessage = message ? { kind: kind || 'error', message: String(message) } : null;
    renderAllowlistTestMessage();
  }

  function renderAllowlistTestMessage() {
    const node = $('allowlist-test-message');
    if (!node) return;
    const info = state.allowlistTestMessage;
    if (!info) {
      node.className = 'alert hidden';
      node.replaceChildren();
      return;
    }
    node.className = 'alert ' + (info.kind || 'error');
    node.textContent = info.message;
  }

  function updateNetworkDiagControls() {
    const busy = Boolean(state.networkDiagBusy || state.networkDiagCopyBusy);
    const runBtn = $('btn-network-diag-run');
    const copyBtn = $('btn-network-diag-copy');
    if (runBtn && runBtn.dataset.busy !== 'true') runBtn.disabled = busy;
    if (copyBtn && copyBtn.dataset.busy !== 'true') {
      const hasReport = Boolean(
        state.networkDiagReport && state.networkDiagReport.report_text,
      );
      copyBtn.disabled = busy || !hasReport;
    }
  }

  function renderNetworkDiagReport() {
    const box = $('network-diag-results');
    if (!box) return;
    const report = state.networkDiagReport;
    if (!report) {
      box.classList.add('hidden');
      box.replaceChildren();
      return;
    }
    const stat = (labelKey, value) =>
      el('div', { class: 'diagnostics-stat' }, [
        el('span', { class: 'diagnostics-stat-label', text: t(labelKey) }),
        el('strong', {
          text:
            value === null || value === undefined || value === ''
              ? t('networkDiag.none')
              : String(value),
        }),
      ]);

    const targetParts = [];
    if (report.target_input) targetParts.push(String(report.target_input));
    if (report.target && String(report.target) !== String(report.target_input || '')) {
      targetParts.push(String(report.target));
    }
    const targetText = targetParts.length ? targetParts.join(' -> ') : t('networkDiag.noTarget');

    const children = [
      el('div', { class: 'network-diag-section-head' }, [
        el('h4', { text: t('networkDiag.summaryTitle') }),
        el('span', {
          class: 'badge ' + networkStatusBadge(report.connected ? 'ok' : 'info'),
          text: phaseLabel(report.connection_phase || 'disconnected'),
        }),
      ]),
      el('div', { class: 'diagnostics-grid' }, [
        stat('networkDiag.connection', phaseLabel(report.connection_phase || 'disconnected')),
        stat('networkDiag.activeProfile', report.active_profile),
        stat('networkDiag.gateway', report.gateway),
        stat('networkDiag.target', targetText),
        stat('networkDiag.snapshotTime', formatTime(report.generated_at_ms)),
      ]),
    ];

    const checks = Array.isArray(report.checks) ? report.checks : [];
    const checkCards = checks.map((check) => {
      const codeText = NETWORK_CODE_KEYS[check.code] ? t(NETWORK_CODE_KEYS[check.code]) : '';
      const detail = check.detail ? String(check.detail) : '';
      return el('div', { class: 'network-check' }, [
        el('div', { class: 'network-check-head' }, [
          el('strong', {
            text: t(NETWORK_CHECK_LABEL_KEYS[check.id] || 'networkDiag.checkUnknown'),
          }),
          el('span', {
            class: 'badge ' + networkStatusBadge(check.status),
            text: NETWORK_STATUS_KEYS[check.status]
              ? t(NETWORK_STATUS_KEYS[check.status])
              : String(check.status || ''),
          }),
        ]),
        el('div', { class: 'network-check-meta' }, [
          el('span', {
            text: t('networkDiag.checkTarget', {
              target: check.target ? String(check.target) : t('networkDiag.none'),
            }),
          }),
          el('span', {
            text: t('networkDiag.checkTimeout', {
              timeout: Number(check.timeout_ms) || 0,
              elapsed: Number(check.duration_ms) || 0,
            }),
          }),
        ]),
        codeText ? el('p', { class: 'network-check-summary', text: codeText }) : null,
        detail ? el('p', { class: 'network-check-detail', text: detail }) : null,
      ]);
    });
    children.push(
      el('section', { class: 'network-diag-block' }, [
        el('h5', { text: t('networkDiag.checksTitle') }),
        el('div', { class: 'network-check-list' }, checkCards),
      ]),
    );

    const proxy = report.proxy || {};
    const proxyEntries = Array.isArray(proxy.entries) ? proxy.entries : [];
    const proxySummaryKey = PROXY_SUMMARY_KEYS[proxy.summary_code] || 'networkDiag.proxyNone';
    const proxyChildren = [
      el('div', { class: 'network-diag-section-head' }, [
        el('h5', { text: t('networkDiag.proxyTitle') }),
        el('span', {
          class: 'badge ' + networkStatusBadge(proxy.status || 'info'),
          text: NETWORK_STATUS_KEYS[proxy.status] ? t(NETWORK_STATUS_KEYS[proxy.status]) : String(proxy.status || ''),
        }),
      ]),
      el('p', { class: 'network-proxy-summary', text: t(proxySummaryKey) }),
    ];
    if (proxy.detail) {
      proxyChildren.push(el('p', { class: 'network-check-detail', text: String(proxy.detail) }));
    }
    if (proxy.local_proxy) {
      proxyChildren.push(
        el('p', { class: 'network-proxy-conflict', text: t('networkDiag.proxyConflictNote') }),
      );
    }
    if (proxy.no_proxy) {
      proxyChildren.push(
        el('p', { class: 'network-proxy-meta' }, [
          el('strong', { text: t('networkDiag.proxyNoProxy') + ': ' }),
          el('span', { text: String(proxy.no_proxy) }),
        ]),
      );
    }
    if (proxyEntries.length) {
      proxyChildren.push(
        el(
          'div',
          { class: 'network-proxy-list' },
          proxyEntries.map((entry) =>
            el('div', { class: 'network-proxy-entry' }, [
              el('div', { class: 'network-check-head' }, [
                el('strong', { text: String(entry.name || entry.source || '') }),
                el('span', {
                  class: 'badge ' + proxyEntryBadge(entry.code),
                  text: PROXY_ENTRY_KEYS[entry.code] ? t(PROXY_ENTRY_KEYS[entry.code]) : String(entry.code || ''),
                }),
              ]),
              entry.local
                ? el('span', { class: 'badge warn', text: t('networkDiag.proxyLocalBadge') })
                : null,
              entry.server
                ? el('p', { class: 'network-proxy-meta' }, [
                    el('strong', { text: t('networkDiag.proxyServer') + ': ' }),
                    el('span', { text: String(entry.server) }),
                  ])
                : null,
              entry.bypass
                ? el('p', { class: 'network-proxy-meta' }, [
                    el('strong', { text: t('networkDiag.proxyBypass') + ': ' }),
                    el('span', { text: String(entry.bypass) }),
                  ])
                : null,
              entry.auto_config
                ? el('p', { class: 'network-proxy-meta' }, [
                    el('strong', { text: t('networkDiag.proxyAutoConfig') + ': ' }),
                    el('span', { text: String(entry.auto_config) }),
                  ])
                : null,
              entry.detail
                ? el('p', { class: 'network-check-detail', text: String(entry.detail) })
                : null,
            ]),
          ),
        ),
      );
    }
    children.push(el('section', { class: 'network-diag-block' }, proxyChildren));

    box.replaceChildren(...children);
    box.classList.remove('hidden');
  }

  function renderDiagnosticsPanel() {
    renderNetworkDiagMessage();
    renderNetworkDiagReport();
    updateNetworkDiagControls();
    renderAllowlistTestMessage();
    renderAllowlistTestResult();
    updateAllowlistTestControls();
  }

  async function handleRunNetworkDiagnostics() {
    if (!tauri) {
      toast('error', t('error.tauriUnavailable'));
      return;
    }
    if (state.networkDiagBusy || state.networkDiagCopyBusy) return;
    const button = $('btn-network-diag-run');
    const targetInput = $('network-diag-target');
    const target = targetInput ? targetInput.value.trim() : '';
    state.networkDiagBusy = true;
    setNetworkDiagMessage(null, null);
    setButtonBusy(button, true, t('networkDiag.running'));
    updateNetworkDiagControls();
    try {
      const report = await invoke('run_network_diagnostics', {
        target: target || null,
      });
      state.networkDiagReport = report || null;
      renderNetworkDiagReport();
    } catch (err) {
      state.networkDiagReport = null;
      const message = t('networkDiag.runFailed', { err: errMessage(err) });
      setNetworkDiagMessage('error', message);
      toast('error', message);
      renderNetworkDiagReport();
    } finally {
      state.networkDiagBusy = false;
      setButtonBusy(button, false);
      updateNetworkDiagControls();
    }
  }

  async function writeTextToClipboard(text) {
    const nav = window.navigator;
    if (nav && nav.clipboard && typeof nav.clipboard.writeText === 'function') {
      try {
        await nav.clipboard.writeText(text);
        return;
      } catch (_err) {
        /* fallback ke textarea + execCommand */
      }
    }
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.top = '-1000px';
    area.style.opacity = '0';
    document.body.appendChild(area);
    let ok = false;
    try {
      area.focus();
      area.select();
      ok = Boolean(document.execCommand && document.execCommand('copy'));
    } catch (_err) {
      ok = false;
    }
    area.remove();
    if (!ok) throw new Error(t('networkDiag.copyUnavailable'));
  }

  async function handleCopyNetworkReport() {
    const report = state.networkDiagReport;
    if (!report || !report.report_text) {
      setNetworkDiagMessage('error', t('networkDiag.copyNoReport'));
      return;
    }
    if (state.networkDiagBusy || state.networkDiagCopyBusy) return;
    const button = $('btn-network-diag-copy');
    state.networkDiagCopyBusy = true;
    setButtonBusy(button, true, t('networkDiag.copying'));
    updateNetworkDiagControls();
    try {
      await writeTextToClipboard(String(report.report_text));
      const message = t('networkDiag.copied');
      setNetworkDiagMessage('success', message);
      toast('success', message);
    } catch (err) {
      const message = t('networkDiag.copyFailed', { err: errMessage(err) });
      setNetworkDiagMessage('error', message);
      toast('error', message);
    } finally {
      state.networkDiagCopyBusy = false;
      setButtonBusy(button, false);
      updateNetworkDiagControls();
    }
  }

  function updateAllowlistTestControls() {
    const button = $('btn-allowlist-test');
    if (button && button.dataset.busy !== 'true') button.disabled = Boolean(state.allowlistTestBusy);
  }

  function renderAllowlistTestResult() {
    const box = $('allowlist-test-result');
    if (!box) return;
    const result = state.allowlistTestResult;
    if (!result) {
      box.classList.add('hidden');
      box.replaceChildren();
      return;
    }
    const children = [];
    if (!result.valid) {
      children.push(
        el('div', { class: 'network-diag-section-head' }, [
          el('h4', { text: t('networkDiag.allowResultTitle') }),
          el('span', { class: 'badge err', text: t('networkDiag.invalidResult') }),
        ]),
      );
      children.push(
        el('p', { class: 'network-check-detail', text: result.error || t('networkDiag.invalidResult') }),
      );
      if (result.input) {
        children.push(
          el('p', { class: 'network-proxy-meta', text: String(result.input) }),
        );
      }
      box.replaceChildren(...children);
      box.classList.remove('hidden');
      return;
    }
    const matchedRules = Array.isArray(result.matched_rules) ? result.matched_rules : [];
    const decision = String(result.decision || 'direct');
    const stat = (labelKey, value) =>
      el('div', { class: 'diagnostics-stat' }, [
        el('span', { class: 'diagnostics-stat-label', text: t(labelKey) }),
        el('strong', { text: value }),
      ]);
    children.push(
      el('div', { class: 'network-diag-section-head' }, [
        el('h4', { text: t('networkDiag.allowResultTitle') }),
        el('span', {
          class: 'badge ' + (result.matched ? 'ok' : 'neutral'),
          text: result.matched ? t('networkDiag.matched') : t('networkDiag.notMatched'),
        }),
      ]),
      el('p', { class: 'network-proxy-meta' }, [
        el('strong', { text: t('networkDiag.target') + ': ' }),
        el('span', { text: String(result.input || '') }),
      ]),
      el('div', { class: 'diagnostics-grid' }, [
        stat(
          'networkDiag.kindLabel',
          t(ALLOWLIST_KIND_KEYS[result.kind] || 'networkDiag.kindUnknown'),
        ),
        stat('networkDiag.normalized', String(result.normalized || t('networkDiag.none'))),
        stat('networkDiag.matched', result.matched ? t('networkDiag.yes') : t('networkDiag.no')),
        stat('networkDiag.vpnScope', result.via_vpn ? t('networkDiag.yes') : t('networkDiag.no')),
        stat(
          'networkDiag.matchType',
          t(ALLOWLIST_MATCH_KEYS[result.match_type] || 'networkDiag.matchNone'),
        ),
        stat(
          'networkDiag.decision',
          t(ALLOWLIST_DECISION_SHORT_KEYS[decision] || 'networkDiag.decisionDirectShort'),
        ),
      ]),
    );
    const rulesBlock = el('div', { class: 'allowlist-match-rules' }, [
      el('span', {
        class: 'diagnostics-stat-label',
        text: t(matchedRules.length > 1 ? 'networkDiag.matchedRules' : 'networkDiag.matchedRule'),
      }),
      matchedRules.length
        ? el(
            'ul',
            { class: 'backup-file-list' },
            matchedRules.map((rule) => el('li', { text: String(rule) })),
          )
        : el('p', { class: 'hint', text: t('networkDiag.noMatchedRule') }),
    ]);
    children.push(rulesBlock);
    children.push(
      el('p', {
        class: 'allowlist-decision-note' + (result.matched ? ' is-vpn' : ''),
        text: t(ALLOWLIST_DECISION_KEYS[decision] || 'networkDiag.decisionDirect'),
      }),
    );
    box.replaceChildren(...children);
    box.classList.remove('hidden');
  }

  async function handleTestAllowlist() {
    if (!tauri) {
      toast('error', t('error.tauriUnavailable'));
      return;
    }
    if (state.allowlistTestBusy) return;
    const input = $('allowlist-test-input');
    const target = input ? input.value.trim() : '';
    if (!target) {
      state.allowlistTestResult = null;
      const message = t('networkDiag.allowEmpty');
      setAllowlistTestMessage('warning', message);
      renderAllowlistTestResult();
      return;
    }
    const button = $('btn-allowlist-test');
    state.allowlistTestBusy = true;
    setAllowlistTestMessage(null, null);
    setButtonBusy(button, true, t('networkDiag.allowTesting'));
    updateAllowlistTestControls();
    try {
      const result = await invoke('test_allowlist_target', { target });
      state.allowlistTestResult = result || null;
      renderAllowlistTestResult();
    } catch (err) {
      state.allowlistTestResult = null;
      const message = t('networkDiag.allowTestFailed', { err: errMessage(err) });
      setAllowlistTestMessage('error', message);
      toast('error', message);
      renderAllowlistTestResult();
    } finally {
      state.allowlistTestBusy = false;
      setButtonBusy(button, false);
      updateAllowlistTestControls();
    }
  }

  /* ------------------------------------------------------------- event wiring */

  function bindEvents() {
    // Navigasi tab
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    // Pemilih bahasa
    document.querySelectorAll('#lang-switch .seg').forEach((btn) => {
      btn.addEventListener('click', () => {
        const lang = btn.dataset.lang;
        if (state.settingsSaving) return;
        if (lang && lang !== state.lang) {
          applyLanguage(lang);
          persistLanguagePreference(lang);
        }
      });
    });

    // Pengaturan aplikasi
    $('settings-form').addEventListener('submit', handleSettingsSave);
    $('settings-form').addEventListener('input', () => {
      state.settingsDirty = true;
    });
    $('settings-form').addEventListener('change', () => {
      state.settingsDirty = true;
    });
    $('btn-settings-reload').addEventListener('click', handleSettingsReload);

    // Backup & pemulihan
    $('btn-backup-export').addEventListener('click', handleBackupExport);
    $('btn-backup-preview').addEventListener('click', handleBackupPreviewClick);
    $('btn-backup-import').addEventListener('click', handleBackupImportClick);
    $('backup-file').addEventListener('change', handleBackupFile);
    $('backup-mode').addEventListener('change', handleBackupModeChange);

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
    $('pf-totp-enabled').addEventListener('change', syncTotpEditorUI);
    $('btn-totp-test').addEventListener('click', handleEditorTotpTest);
    $('btn-totp-remove').addEventListener('click', handleEditorTotpRemove);
    $('profile-search').addEventListener('input', (event) => {
      state.profileQuery = event.target.value;
      persistProfileView();
      renderProfiles();
    });
    $('profile-filter-group').addEventListener('change', (event) => {
      state.profileGroupFilter = event.target.value;
      persistProfileView();
      renderProfiles();
    });
    $('profile-filter-tag').addEventListener('change', (event) => {
      state.profileTagFilter = event.target.value;
      persistProfileView();
      renderProfiles();
    });
    $('profile-sort').addEventListener('change', (event) => {
      const value = event.target.value;
      state.profileSort = ['order', 'name', 'last_used'].includes(value) ? value : 'order';
      persistProfileView();
      renderProfiles();
    });
    $('btn-profile-clear-filters').addEventListener('click', clearProfileFilters);

    // Allowlist global
    $('global-allowlist').addEventListener('input', scheduleAllowlistPreview);
    $('btn-allowlist-save').addEventListener('click', handleAllowlistSave);
    $('btn-allowlist-reload').addEventListener('click', handleAllowlistReload);

    // Modal hubungkan
    $('connect-form').addEventListener('submit', handleConnectSubmit);

    // Modal prompt / OTP
    $('prompt-form').addEventListener('submit', handlePromptSubmit);
    $('prompt-cancel').addEventListener('click', handlePromptCancel);
    $('btn-prompt-totp-fill').addEventListener('click', handlePromptTotpRefresh);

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
      updateLogPauseState();
      if (state.logAutoScroll) {
        const consoleEl = $('log-console');
        consoleEl.scrollTop = consoleEl.scrollHeight;
      }
    });
    $('log-search').addEventListener('input', (event) => {
      state.logQuery = String(event.target.value || '');
      renderLogs();
    });
    $('btn-logs-export').addEventListener('click', handleExportLogs);
    $('btn-logs-clear').addEventListener('click', handleClearLogs);
    $('btn-logs-reload').addEventListener('click', reloadLogs);

    // Diagnostics
    $('btn-diagnostics-preview').addEventListener('click', handlePreviewDiagnostics);
    $('btn-diagnostics-export').addEventListener('click', handleExportDiagnostics);

    // Network diagnostics & allowlist tester
    $('btn-network-diag-run').addEventListener('click', handleRunNetworkDiagnostics);
    $('btn-network-diag-copy').addEventListener('click', handleCopyNetworkReport);
    $('btn-allowlist-test').addEventListener('click', handleTestAllowlist);
    $('network-diag-target').addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        handleRunNetworkDiagnostics();
      }
    });
    $('allowlist-test-input').addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        handleTestAllowlist();
      }
    });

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

  function handleNotificationAction(payload) {
    const action = payload && typeof payload.action === 'string' ? payload.action : 'dashboard';
    if (action === 'prompt') {
      switchTab('dashboard');
      syncPromptModal();
      return;
    }
    if (action === 'update') {
      openModal('modal-update', $('update-recheck'));
      const u = state.update;
      if (!u.info || !u.info.has_update) {
        if (!updateBusy()) checkForUpdate({ silent: false });
      } else {
        renderUpdateUI();
      }
      return;
    }
    switchTab('dashboard');
  }

  function onNotificationActionEvent(payload) {
    if (!state.ready) {
      pendingNotificationAction = payload;
      return;
    }
    handleNotificationAction(payload);
  }

  function renderDynamicViews() {
    renderAppInfo();
    renderUpdateUI();
    renderProfileSelect();
    renderProfiles();
    renderStatus();
    renderAllowlistPreview(state.allowlistPreview || normalizeAllowlist(state.allowlist));
    updateAllowlistNavCount();
    renderSettingsLanguageField();
    renderLogs();
    renderDiagnosticsUI();
    renderDiagnosticsPanel();
    updateNavLogDot();
    syncPromptModal();
    $('nav-profile-count').textContent = String(state.profiles.length);
  }

  function applyLanguage(lang) {
    if (lang && I18N) I18N.setLanguage(lang);
    state.lang = currentLang();
    document.documentElement.lang = state.lang;
    updateLanguageSwitch();
    applyStaticTranslations();
    renderDynamicViews();
    renderBackupUI();

    if (state.confirmOptions) renderConfirm();
    if (isModalOpen('modal-connect')) {
      renderConnectModalTexts();
      if (state.connectBusy) {
        setButtonBusy($('connect-submit'), true, t('connect.preparing'));
        setConnectProgress(true, t('connect.preflight'));
      }
    }
    if (state.editorOpen) {
      const item = state.profiles.find((entry) => entry.profile.id === state.editorId) || null;
      renderEditorTexts(item);
    }
    if (isModalOpen('modal-import')) {
      renderImportFileName();
      if (state.importPreview) {
        const currentBox = $('import-save-password');
        const wasChecked =
          currentBox && !currentBox.disabled ? currentBox.checked : null;
        renderImportPreview(state.importPreview);
        const nextBox = $('import-save-password');
        if (nextBox && wasChecked !== null && !nextBox.disabled) nextBox.checked = wasChecked;
      }
    }
    if (state.status && state.status.prompt && isModalOpen('modal-prompt')) {
      applyPromptTexts(state.status.prompt);
      if (state.promptBusy) setButtonBusy($('prompt-submit'), true, t('prompt.sending'));
    }
  }

  function renderAll() {
    renderAppInfo();
    renderUpdateUI();
    renderProfileSelect();
    renderProfiles();
    renderStatus();
    renderAllowlistEditor();
    renderSettings();
    renderBackupUI();
    renderLogs();
    renderDiagnosticsUI();
    renderDiagnosticsPanel();
    updateNavLogDot();
    syncPromptModal();
    $('nav-profile-count').textContent = String(state.profiles.length);
  }

  async function init() {
    document.documentElement.lang = state.lang;
    loadProfileView();
    updateLanguageSwitch();
    applyStaticTranslations();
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
      await tauri.event.listen('notification-action', (event) =>
        onNotificationActionEvent(event.payload),
      );
    } catch (err) {
      toast('error', t('toast.listenFailed', { err: errMessage(err) }));
    }

    try {
      const boot = await invoke('bootstrap');
      state.appInfo = boot.app_info || null;
      state.profiles = Array.isArray(boot.profiles) ? boot.profiles : [];
      state.logs = Array.isArray(boot.logs) ? boot.logs.slice(-MAX_LOGS) : [];
      state.status = boot.status || null;
      state.allowlist = normalizeAllowlist(boot.allowlist);
      state.settings = normalizeSettings(boot.settings);
      if (
        state.settings.last_profile_id &&
        state.profiles.some((item) => item.profile.id === state.settings.last_profile_id)
      ) {
        state.selectedProfileId = state.settings.last_profile_id;
      }
      state.lastShownError = boot.status && boot.status.last_error ? boot.status.last_error : null;
      state.lastWarningsKey = JSON.stringify((boot.status && boot.status.warnings) || []);
      state.lastReconnectKey = reconnectKey(
        normalizeReconnect(boot.status && boot.status.reconnect),
      );
      state.ready = true;

      // Preferensi bahasa backend menjadi acuan bila tersimpan; bila belum ada,
      // bahasa aktif UI (localStorage/deteksi) disinkronkan ke backend.
      let needsLanguageSync = false;
      if (state.settings.language && state.settings.language !== state.lang) {
        applyLanguage(state.settings.language);
      } else if (!state.settings.language) {
        state.settings = Object.assign({}, normalizeSettings(state.settings), {
          language: state.lang || 'en',
        });
        needsLanguageSync = true;
      }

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

      if (needsLanguageSync) persistLanguagePreference(state.lang, { silent: true });

      if (pendingStatus) {
        const queued = pendingStatus;
        pendingStatus = null;
        applyStatus(queued);
      }
      if (pendingNotificationAction) {
        const queuedAction = pendingNotificationAction;
        pendingNotificationAction = null;
        handleNotificationAction(queuedAction);
      }
    } catch (err) {
      state.ready = true;
      pendingLogs.length = 0;
      pendingStatus = null;
      pendingNotificationAction = null;
      renderAll();
      toast('error', t('toast.loadInitialFailed', { err: errMessage(err) }));
    }
    maybeShowElevationPrompt();
    if (tauri && normalizeSettings(state.settings).auto_check_updates) {
      checkForUpdate({ silent: true });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
