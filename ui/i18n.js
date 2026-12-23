/* ==========================================================================
   SplitForti - terjemahan antarmuka (English / Bahasa Indonesia)
   Tanpa build step: dimuat sebelum app.js lewat window.SplitFortiI18n.
   ========================================================================== */

(function () {
  'use strict';

  const STORAGE_KEY = 'splitforti.lang';
  const SUPPORTED = ['en', 'id'];
  const DEFAULT_LANGUAGE = 'en';

  const MESSAGES = {
    en: {
      'app.subtitle': 'Split-tunnel VPN',
      'lang.label': 'Language',
      'lang.switchAria': 'Application language',
      'lang.en': 'English',
      'lang.id': 'Bahasa Indonesia',

      'nav.aria': 'Main navigation',
      'nav.dashboard': 'Dashboard',
      'nav.profiles': 'Profiles',
      'nav.allowlist': 'Allowlist',
      'nav.logs': 'Logs',
      'nav.settings': 'Settings',

      'phase.disconnected': 'Disconnected',
      'phase.connecting': 'Connecting...',
      'phase.connected': 'Connected',
      'phase.disconnecting': 'Disconnecting...',

      'common.cancel': 'Cancel',
      'common.close': 'Close',
      'common.reload': 'Reload',
      'common.delete': 'Delete',
      'common.edit': 'Edit',
      'common.duplicate': 'Duplicate',
      'common.noData': 'No data yet.',
      'error.unknown': 'Unknown error',
      'error.tauriUnavailable': 'Tauri bridge is unavailable. Run the app through SplitForti.',
      'toast.dismiss': 'Dismiss notification',
      'toast.syncFailed': 'Failed to sync status: {err}',
      'toast.loadAppInfoFailed': 'Failed to load app info: {err}',
      'toast.loadProfilesFailed': 'Failed to load profile list: {err}',
      'toast.loadAllowlistFailed': 'Failed to load global allowlist: {err}',
      'toast.loadLogsFailed': 'Failed to load logs: {err}',
      'toast.clearLogsFailed': 'Failed to clear logs: {err}',
      'toast.listenFailed': 'Failed to register event listeners: {err}',
      'toast.loadInitialFailed': 'Failed to load initial data: {err}',

      'sidebar.updateCheck': 'Check for Updates',

      'dashboard.title': 'Connection Dashboard',
      'dashboard.subtitle':
        'Access internal pages through the VPN; external pages keep using your regular internet connection.',
      'dashboard.profileLabel': 'VPN Profile',
      'status.disconnected.title': 'VPN is not connected',
      'status.disconnected.subtitle': 'Select a profile and connect to enable internal routes and DNS.',
      'connect.button': 'Connect VPN',
      'step.prepare': 'Preparing connection',
      'step.starting.label': 'Starting OpenConnect',
      'step.authenticating.label': 'Authentication & verification',
      'step.tunnel.label': 'Establishing tunnel',
      'step.applying_routes.label': 'Applying routes & DNS',
      'step.ready.label': 'Session ready',
      'step.starting.hint': 'Starting the openconnect process and preparing the session channel.',
      'step.authenticating.hint': 'Waiting for server authentication; OTP/2FA is requested when needed.',
      'step.tunnel.hint': 'OpenConnect is connected; waiting for route and DNS details from the gateway.',
      'step.applying_routes.hint': 'Installing split routes and NRPT rules.',
      'step.ready.hint': 'Split routes and NRPT rules are active.',
      'stat.ip': 'IP Address',
      'stat.interface': 'Interface',
      'stat.routes': 'Internal Routes',
      'stat.domains': 'Internal Domains',
      'dashboard.dnsTitle': 'Internal DNS',
      'dashboard.activeProfileTitle': 'Active Profile',
      'dashboard.routesTitleActive': 'Active Internal Routes',
      'dashboard.routesTitleGlobal': 'Internal Route Targets (Global Allowlist)',
      'dashboard.domainsTitleActive': 'Active Internal Domains',
      'dashboard.domainsTitleGlobal': 'Internal Domain Targets (Global Allowlist)',
      'dashboard.noDnsConnected': 'The session did not report internal DNS.',
      'dashboard.noActiveSession': 'No active session.',
      'dashboard.noRoutesSession': 'The session did not report internal routes.',
      'dashboard.noRoutesGlobal': 'The global allowlist has no IPv4 routes yet. Configure them under Allowlist.',
      'dashboard.noDomainsSession': 'No active internal domains.',
      'dashboard.noDomainsGlobal':
        'The global allowlist has no internal domains yet. Configure them under Allowlist.',
      'dashboard.routesTooltipSession': 'Active session IPv4 routes',
      'dashboard.routesTooltipGlobal': 'IPv4 route targets from the global allowlist',
      'dashboard.domainsTooltipSession': 'Active session internal domains',
      'dashboard.domainsTooltipGlobal': 'Internal domain targets from the global allowlist',

      'status.connectingTitle': 'Connecting to {name}...',
      'status.preparingConnection': 'Preparing connection...',
      'status.promptWaiting': 'openconnect is waiting for your verification answer.',
      'status.connectedTitle': '{name} connected',
      'status.connectedSubtitle':
        'Internal pages are routed through the VPN; external pages keep using your regular internet connection.',
      'status.disconnectingTitle': 'Disconnecting...',
      'status.disconnectingSubtitle': 'Stopping openconnect and cleaning up internal routes and DNS rules.',
      'status.lastErrorSubtitle':
        'The previous connection ended with an error. Check the details below, then try again.',
      'status.addProfile': 'Add Profile',
      'status.importConfig': 'Import Configuration',
      'status.disconnect': 'Disconnect VPN',
      'status.disconnectingButton': 'Disconnecting...',
      'status.sync': 'Sync',
      'status.syncTitle': 'Sync status and app info from the backend',
      'status.waitingVerification': 'Waiting for verification answer',
      'status.stepCounter': 'Step {current}/{total} - {label}',
      'status.errorTitle': 'Error',
      'status.warningsTitle': 'Warnings ({count})',
      'reconnect.waitingTitle': 'Waiting to reconnect',
      'reconnect.waitingDetail':
        'Attempt {attempt} of {max} in {seconds}s. Click Disconnect VPN to stop.',
      'reconnect.waitingNowDetail': 'Attempt {attempt} of {max} starting now.',
      'reconnect.tryingTitle': 'Reconnecting to VPN...',
      'reconnect.tryingDetail': 'Attempt {attempt} of {max}.',
      'reconnect.failedTitle': 'Auto-reconnect failed',
      'reconnect.failedDetail':
        'Stopped after {attempt} of {max} attempts. Connect manually to try again.',
      'reconnect.sidebarWaiting': 'Reconnect in {seconds}s',
      'reconnect.sidebarWaitingNow': 'Reconnecting now',
      'reconnect.sidebarTrying': 'Reconnecting...',
      'reconnect.sidebarFailed': 'Reconnect failed',
      'reconnect.cancel': 'Cancel Reconnect',
      'reconnect.lastError': 'Last error: {message}',
      'reconnect.toastWaiting':
        'VPN dropped. Reconnecting in {seconds}s (attempt {attempt}/{max}).',
      'reconnect.toastWaitingNow': 'VPN dropped. Reconnecting now (attempt {attempt}/{max}).',
      'reconnect.toastFailed': 'Auto-reconnect failed after {attempt} of {max} attempts.',
      'prompt.kindVerify': 'Verification',
      'prompt.answerAction': 'Answer',

      'kv.profile': 'Profile',
      'kv.gateway': 'Gateway',
      'kv.username': 'Username',
      'kv.protocol': 'Protocol',
      'kv.phase': 'Phase',
      'kv.profileId': 'Profile ID',
      'kv.status': 'Status',
      'kv.noSession': 'No active VPN session.',
      'kv.hint': 'Hint',
      'kv.hintConnect': 'Select a profile above, then click "Connect VPN".',

      'meta.loading': 'Loading app info...',
      'meta.version': 'Version',
      'meta.config': 'Configuration',
      'meta.runtime': 'Runtime',
      'meta.administrator': 'Administrator',
      'meta.yes': 'Yes',
      'meta.no': 'No',
      'meta.sidecar': 'Sidecar',
      'meta.ready': 'Ready',
      'meta.incomplete': 'Incomplete',
      'meta.resourcesMissingTitle': 'Resource directory not found',
      'meta.credentials': 'Credentials',
      'banner.warning': 'Warning',
      'banner.error': 'Attention',
      'banner.notElevated':
        'SplitForti is not running as Administrator. Click "Run as Administrator" or restart the app as Administrator so routes and DNS rules can be applied.',
      'banner.resourcesIncomplete':
        'OpenConnect resources are incomplete (openconnect.exe, wintun.dll, vpnc-script-win.js, splitforti-script.js).',
      'banner.checkedDir': 'Checked directory: {dir}',
      'banner.resourceDirNotFound': 'Resource directory not found.',
      'banner.tauriUnavailable':
        'Tauri bridge is unavailable. Run the app through SplitForti instead of opening index.html directly in a browser.',

      'update.title': 'SplitForti Update',
      'update.checking': 'Checking GitHub for the latest update.',
      'update.sidebarUnavailable': 'Updates unavailable',
      'update.sidebarRunApp': 'Run SplitForti to check for updates.',
      'update.restarting': 'Restarting...',
      'update.sidebarRestartReady': 'Update ready to install.',
      'update.sidebarInstalling': 'Installing update...',
      'update.sidebarPreparing': 'Preparing update...',
      'update.sidebarChecking': 'Checking...',
      'update.sidebarContacting': 'Contacting GitHub.',
      'update.sidebarAvailable': 'Update v{version} available',
      'update.sidebarAvailableNote': 'Click to view details and install.',
      'update.sidebarUpToDate': 'SplitForti is up to date.',
      'update.sidebarErrorNote': 'Could not check for updates. Click to try again.',
      'update.vpnWarning': 'Disconnect the VPN before installing an update.',
      'update.processing': 'Processing update...',
      'update.install': 'Download & Install Update',
      'update.installedVersion': 'Installed version',
      'update.loading': 'Loading...',
      'update.modeLabel': 'Update mode',
      'update.modeInstaller': 'installer (NSIS)',
      'update.modePortable': 'portable (single file)',
      'update.latestMessage': 'SplitForti v{version} is the latest version available.',
      'update.newVersion': 'New version: v{version}',
      'update.released': 'Released {date}',
      'update.releaseNotes': 'Release notes:\n{notes}',
      'update.noNotes': 'No release notes.',
      'update.phase.downloading': 'Downloading update...',
      'update.phase.verifying': 'Verifying signature...',
      'update.phase.installing': 'Preparing installation...',
      'update.phase.restarting': 'Restarting app...',
      'update.phase.processing': 'Processing update...',
      'update.downloaded': '{size} downloaded',
      'update.modeHint.default': 'Updates are checked from the signed latest.json manifest on GitHub Releases.',
      'update.modeHint.installer':
        'Installer mode (NSIS): the official installer is downloaded, its signature is verified, then installation replaces the old version and restarts SplitForti.',
      'update.modeHint.portable':
        'Portable mode: the new executable is written to the SplitForti folder and its signature is verified, then it replaces the old executable when the app closes to restart. The executable folder must be writable.',
      'update.recheck': 'Check Again',
      'update.close': 'Close',
      'update.toastAvailable': 'SplitForti update v{version} is available.',
      'update.toastUpToDate': 'SplitForti is up to date.',
      'update.toastCheckFailed': 'Failed to check for updates: {err}',
      'update.toastPortableScheduled': 'SplitForti will close briefly and reopen with the new version.',
      'update.toastInstallerScheduled': 'The update installer has started. SplitForti will close and restart.',
      'update.exitFailed':
        'The update is ready, but the app could not close automatically: {err}. Close SplitForti manually to finish installing.',
      'update.unknownOutcome': 'Unknown update installation result: {outcome}',
      'update.toastInstallFailed': 'Failed to install update: {err}',

      'title.connected': '{name} (Connected) - SplitForti',
      'title.connecting': 'Connecting to {name}... - SplitForti',
      'title.reconnecting': 'Reconnecting... - SplitForti',
      'title.reconnectFailed': 'Reconnect failed - SplitForti',

      'format.openfortivpn-config': 'OpenFortiVPN - configuration file',
      'format.openfortivpn-cli': 'OpenFortiVPN - CLI command',
      'format.openconnect-config': 'OpenConnect - configuration file',
      'format.openconnect-cli': 'OpenConnect - CLI command',
      'format.forticlient-xml': 'FortiClient - XML export',
      'format.unknown': 'Unknown',

      'profiles.title': 'VPN Profiles',
      'profiles.subtitle':
        "Manage each profile's gateway and credentials. The internal pages list is shared globally under Allowlist.",
      'profiles.import': 'Import Configuration',
      'profiles.add': 'Add Profile',
      'profiles.connect': 'Connect',
      'profiles.disconnectFirst': 'Disconnect the active session first',
      'profiles.connectTitle': 'Connect using this profile',
      'profiles.savedPassword': 'Saved password',
      'profiles.noSavedPassword': 'No saved password',
      'profiles.authGroup': 'Auth group',
      'profiles.dtlsOff': 'disabled',
      'profiles.certPresent': 'present',
      'profiles.allowEmpty': 'Global allowlist is empty - configure internal pages under Allowlist.',
      'profiles.allowShared': 'Shared global allowlist',
      'profiles.routesCount.one': '{count} IPv4 route',
      'profiles.routesCount.other': '{count} IPv4 routes',
      'profiles.domainsCount.one': '{count} internal domain',
      'profiles.domainsCount.other': '{count} internal domains',
      'profiles.emptyTitle': 'No VPN profiles yet',
      'profiles.emptyBody':
        'Add a profile manually or import an existing openfortivpn/openconnect configuration. The internal pages list (domains or IPs) accessible through the VPN is shared globally and configured under Allowlist.',
      'profiles.deleteTitle': 'Delete Profile',
      'profiles.deleteMessage':
        'Delete profile "{name}"? The saved password for this profile will also be removed. An active VPN session is not affected.',
      'profiles.deleteConfirm': 'Delete Profile',
      'profiles.deleted': 'Profile "{name}" deleted.',
      'profiles.searchLabel': 'Search',
      'profiles.searchPlaceholder': 'Name, gateway, username, group, or tag',
      'profiles.filterGroup': 'Group',
      'profiles.filterTag': 'Tag',
      'profiles.allGroups': 'All groups',
      'profiles.allTags': 'All tags',
      'profiles.sortBy': 'Sort by',
      'profiles.sortOrder': 'Custom order',
      'profiles.sortName': 'Name (A-Z)',
      'profiles.sortLastUsed': 'Last used',
      'profiles.clearFilters': 'Clear Filters',
      'profiles.filteredSummary': 'Showing {shown} of {total} profiles',
      'profiles.noMatchTitle': 'No matching profiles',
      'profiles.noMatchBody':
        'No profiles match the current search or filter. Clear the filters or try another keyword.',
      'profiles.group': 'Group',
      'profiles.tags': 'Tags',
      'profiles.lastUsed': 'Last used',
      'profiles.order': 'Order',
      'profiles.duplicateTitle': 'Duplicate Profile',
      'profiles.duplicateMessage':
        'Duplicate profile "{name}"? A new profile will be created with a new ID. Saved passwords/credentials are not copied; enter the password again if needed.',
      'profiles.duplicateConfirm': 'Duplicate Profile',
      'profiles.duplicated': 'Profile "{name}" duplicated. Enter the password again if needed.',

      'editor.addTitle': 'Add Profile',
      'editor.editTitle': 'Edit Profile',
      'editor.subtitleAdd':
        "Enter the profile's gateway and credentials. Internal pages are configured globally under Allowlist.",
      'editor.subtitleEdit':
        'Update settings for "{name}". Internal pages are configured globally under Allowlist.',
      'editor.back': 'Back to List',
      'editor.save': 'Save Profile',
      'editor.saving': 'Saving...',
      'editor.passwordSavedPlaceholder': 'Leave blank to keep the saved password',
      'editor.passwordPlaceholder': 'Enter password (optional)',
      'editor.passwordSavedHint': 'The password is stored in Credential Manager. Enter a new one only to replace it.',
      'editor.passwordNoSavedHint': 'No saved password yet. Enter one if you want to save it.',
      'editor.passwordHint':
        'Passwords are never stored in profiles.json; they are kept in Windows Credential Manager.',
      'editor.mtuError': 'MTU must be a number between 576 and 1500.',
      'editor.orderError': 'Sort order must be a whole number of 0 or more.',
      'editor.toastUpdated': 'Profile updated.',
      'editor.toastCreated': 'Profile saved.',

      'field.name': 'Profile Name',
      'field.namePlaceholder': 'e.g. Head Office',
      'field.protocol': 'Protocol',
      'field.gateway': 'Gateway',
      'field.gatewayPlaceholder': 'vpn.example.com:443 or 203.0.113.10:10443',
      'field.gatewayHint': 'Host, host:port, or URL. Default port is 443 when omitted.',
      'field.username': 'Username',
      'field.password': 'Password',
      'field.mtu': 'MTU',
      'field.mtuHint': 'Range 576-1500. Default 1354.',
      'field.cert': 'Server Certificate Pin',
      'field.certPlaceholder': 'pin-sha256:... or 64-char hex SHA-256',
      'field.certHint': 'Optional. A 64-character SHA-256 hex string is converted to `pin-sha256:`.',
      'field.authgroup': 'Auth Group',
      'field.optional': 'Optional',
      'field.group': 'Group',
      'field.groupPlaceholder': 'e.g. Head Office',
      'field.groupHint': 'Optional. Used to filter profiles.',
      'field.tags': 'Tags',
      'field.tagsPlaceholder': 'e.g. office, production',
      'field.tagsHint': 'Separate tags with commas.',
      'field.order': 'Sort Order',
      'field.orderPlaceholder': 'Automatic',
      'field.orderHint':
        'Lower numbers appear first. Leave 0 or blank to place new profiles at the end.',
      'field.noDtls': 'Disable DTLS (`--no-dtls`)',
      'field.savePassword': 'Save password to Windows Credential Manager',
      'editor.allowlistHint':
        'The internal pages allowlist (domains, URLs, IPs, or CIDRs) is global for all profiles and is managed under **Allowlist**.',

      'allowlist.title': 'Global Allowlist',
      'allowlist.subtitle':
        'Internal pages (domains, URLs, IPs, or CIDRs) accessed through the VPN. Applies to all profiles and takes effect immediately when connecting.',
      'allowlist.label': 'Internal Pages List (Allowlist)',
      'allowlist.placeholder':
        '# Example:\n10.*\n192.168.*\n10.0.0.0/8\n10.1.2.3\ngitlab.example.com\n*.domain.com',
      'allowlist.hint':
        'One entry per line: IPv4 wildcard (`10.*`, `10.1.*`, `192.168.*`, `10.1.2.*`), CIDR (`10.0.0.0/8`), single IP, domain (`gitlab.example.com`), domain wildcard (`*.domain.com` or `.domain.com`), or URL. Lines starting with `#` are comments. IPv4 wildcards such as `10.*` are converted to CIDR `10.0.0.0/8`.',
      'allowlist.previewTitle': 'Allowlist Preview',
      'allowlist.save': 'Save Allowlist',
      'allowlist.saving': 'Saving...',
      'allowlist.routesBadge.one': '{count} route',
      'allowlist.routesBadge.other': '{count} routes',
      'allowlist.domainsBadge.one': '{count} domain',
      'allowlist.domainsBadge.other': '{count} domains',
      'allowlist.errorsBadge.one': '{count} error',
      'allowlist.errorsBadge.other': '{count} errors',
      'allowlist.valid': 'valid',
      'allowlist.errors': 'Errors',
      'allowlist.previewEmpty':
        'No allowlist entries yet. Add an IPv4 wildcard (e.g. 10.*), CIDR, IP, or internal domain.',
      'allowlist.routesSection': 'IPv4 Routes',
      'allowlist.domainsSection': 'Domains / Suffixes',
      'allowlist.noRoutes': 'No IPv4 routes yet.',
      'allowlist.noDomains': 'No internal domains yet.',
      'allowlist.reloaded':
        'Global allowlist reloaded: {routes} IPv4 routes, {domains} internal domains.',
      'allowlist.invalid': 'Allowlist is not valid yet: {error}',
      'allowlist.saved': 'Global allowlist saved ({routes} IPv4 routes, {domains} internal domains).',

      'logs.title': 'Console Log',
      'logs.subtitle': '`openconnect` output and application messages. Buffer keeps the last 1000 entries.',
      'logs.clear': 'Clear Log',
      'logs.filterAria': 'Log stream filter',
      'logs.filterAll': 'All',
      'logs.follow': 'Follow latest logs',
      'logs.empty': 'No logs yet. openconnect output and application messages will appear here.',
      'logs.emptyFilter': 'No logs for stream "{filter}".',
      'logs.emptySearch': 'No logs match "{query}" with the current filter.',
      'logs.searchPlaceholder': 'Search log text...',
      'logs.searchAria': 'Search log text',
      'logs.count': 'Showing {shown} of {total}',
      'logs.paused': 'Auto-scroll paused',
      'logs.export': 'Save Log...',
      'logs.exporting': 'Saving...',
      'logs.exported': 'Log exported: {filename}',
      'logs.exportedPath': 'Log exported and saved to {path}',
      'logs.exportFailed': 'Failed to export log: {err}',

      'diagnostics.title': 'Diagnostics Bundle',
      'diagnostics.intro':
        'Create a text bundle with app version, distribution mode, connection status, concise adapter/route/NRPT info, and redacted logs. Review the summary before saving.',
      'diagnostics.preview': 'Preview Bundle',
      'diagnostics.previewing': 'Preparing...',
      'diagnostics.export': 'Save Diagnostics...',
      'diagnostics.exporting': 'Saving...',
      'diagnostics.summaryTitle': 'Bundle Contents Summary',
      'diagnostics.distributionMode': 'Mode: {mode}',
      'diagnostics.redactionNote':
        'Automatic redaction is applied to passwords, OTP, tokens, cookies, Authorization headers, and other secret patterns ({count} replacements in this snapshot).',
      'diagnostics.appVersion': 'App Version',
      'diagnostics.connectionPhase': 'Connection Status',
      'diagnostics.activeProfile': 'Active Profile',
      'diagnostics.interface': 'Interface',
      'diagnostics.assignedIp': 'Assigned IP',
      'diagnostics.routes': 'Route Count',
      'diagnostics.nrptDomains': 'NRPT Domains',
      'diagnostics.dnsServers': 'DNS Servers',
      'diagnostics.allowlist': 'Global Allowlist',
      'diagnostics.allowlistValue': '{routes} routes, {domains} domains',
      'diagnostics.logEntries': 'Log Entries',
      'diagnostics.systemProbe': 'Adapter/Route/NRPT Probe',
      'diagnostics.available': 'Available',
      'diagnostics.unavailable': 'Unavailable',
      'diagnostics.sectionsCount': 'Sections',
      'diagnostics.sections': 'Included Sections',
      'diagnostics.sectionItem': '{section}: {lines} lines, {bytes} bytes',
      'diagnostics.sectionApplication': 'Application',
      'diagnostics.sectionConnection': 'Connection Status',
      'diagnostics.sectionAdapter': 'Adapter & Runtime Info',
      'diagnostics.sectionRoutes': 'Routes',
      'diagnostics.sectionNrpt': 'NRPT / DNS',
      'diagnostics.sectionAllowlist': 'Global Allowlist',
      'diagnostics.sectionLogs': 'Logs',
      'diagnostics.sectionUnknown': 'Section',
      'diagnostics.none': '(none)',
      'diagnostics.previewFailed': 'Failed to prepare diagnostics preview: {err}',
      'diagnostics.exported': 'Diagnostics saved: {filename}',
      'diagnostics.exportedPath': 'Diagnostics saved to {path}',
      'diagnostics.exportFailed': 'Failed to save diagnostics: {err}',

      'connect.title': 'Connect VPN',
      'connect.activeSession': 'A VPN session is still active. Disconnect it first.',
      'connect.allowSummary': 'Global allowlist: {routes} IPv4 routes, {domains} internal domains',
      'connect.allowEmpty': 'Global allowlist is empty - configure it first under Allowlist',
      'connect.noUsername': 'no username',
      'connect.savedPlaceholder': 'Leave blank to use the saved password',
      'connect.savedHint':
        'The password is stored in Windows Credential Manager. Enter a new password only if you want to replace it.',
      'connect.savedRememberHint':
        'If you enter a new password: leave checked to save it, or uncheck to use it once (the old saved password is removed). If the field is left blank, the saved password is still used.',
      'connect.passwordPlaceholder': 'Enter VPN password',
      'connect.noSavedHint': 'No saved password for this profile yet.',
      'connect.rememberHint': 'Check to save the password to Windows Credential Manager for next time.',
      'connect.preparing': 'Preparing...',
      'connect.preflight':
        'Step 1/6 - Preparing connection: validating profile, allowlist, credentials, and route files...',
      'connect.profileNotFound': 'Profile not found. Reload the profile list.',
      'connect.passwordRequired': 'A password is required for profiles without a saved password.',
      'connect.submit': 'Connect',
      'connect.savePassword': 'Save password to Windows Credential Manager',

      'prompt.verifyTitle': 'Verification Required',
      'prompt.otpTitle': 'Verification Code (OTP)',
      'prompt.label': 'Verification code',
      'prompt.hint': 'The answer is sent directly to `openconnect` and is not written to the log.',
      'prompt.cancel': 'Cancel Connection',
      'prompt.submit': 'Send Answer',
      'prompt.messageFallback': 'Enter the requested answer.',
      'prompt.otpLabel': 'OTP / token code',
      'prompt.answerLabel': 'Answer',
      'prompt.otpPlaceholder': 'e.g. 123456',
      'prompt.answerPlaceholder': 'Type your answer',
      'prompt.enterAnswer': 'Enter an answer first.',
      'prompt.sending': 'Sending...',

      'import.title': 'Import Configuration',
      'import.intro':
        'Paste the contents of an **openfortivpn** / **openconnect** configuration or CLI command, or a **FortiClient** XML export, or choose a file from your computer. Any password found is not shown in the preview.',
      'import.chooseFile': 'Choose File',
      'import.noFile': 'No file selected.',
      'import.content': 'Configuration Content',
      'import.hintLabel': 'File name / format hint (optional)',
      'import.hintPlaceholder': 'e.g. vpn.conf',
      'import.exportPassword': 'FortiClient export password (optional)',
      'import.exportPasswordPlaceholder': 'Only for FortiClient XML files exported with a password',
      'import.exportPasswordHint':
        'Used to decrypt stored usernames/passwords (EncX) in FortiClient XML exports (`FCConfig -p`). Not stored as a VPN password.',
      'import.preview': 'Preview',
      'import.multiHint':
        'For FortiClient XML exports with multiple SSL-VPN connections: click Preview, then Import All Connections.',
      'import.saveAll': 'Import All Connections',
      'import.saveAllCount': 'Import All Connections ({count})',
      'import.saveProfile': 'Save Profile',
      'import.previewHead': 'Profile Preview',
      'import.sectionSummary': 'Profile Summary',
      'import.sectionCredentials': 'Credentials',
      'import.sectionRoutes': 'IPv4 Routes',
      'import.sectionDomains': 'Internal Domains / Suffixes',
      'import.kvName': 'Name',
      'import.kvCert': 'Certificate pin',
      'import.kvNoDtls': 'Disable DTLS',
      'import.passwordFoundXml':
        'The stored password was successfully decrypted from the FortiClient configuration. Passwords are not shown in the preview and are only saved when the option below is checked.',
      'import.passwordFound':
        'A password was found in the configuration. Passwords are not shown in the preview and are only saved when the option below is checked.',
      'import.passwordNone':
        'No password in the configuration. You can fill it in through Edit Profile or when connecting.',
      'import.noRoutesHint':
        'No routes from the configuration. Add them under Allowlist so internal pages are reachable.',
      'import.noDomainsHint': 'No internal domains from the configuration.',
      'import.connectionName': 'Connection {index}',
      'import.connectionSelect': 'VPN connection in file ({count})',
      'import.warningsTitle': 'Warnings ({count})',
      'import.savePasswordCheckbox':
        'Save password from configuration to Windows Credential Manager',
      'import.emptyContent': 'Paste configuration content or choose a file first.',
      'import.processing': 'Processing...',
      'import.previewFirst': 'Click "Preview" first before saving the profile.',
      'import.previewFirstAll': 'Click "Preview" first before importing all connections.',
      'import.importedOne': 'Profile "{name}" imported ({format}).',
      'import.passwordSavedSuffix': ' Password saved in Credential Manager.',
      'import.finishedWarnings':
        'Import finished with {count} warnings. Open the Allowlist tab to review the global allowlist and Edit Profile for settings.',
      'import.importing': 'Importing...',
      'import.importedAll': '{count} connections imported ({format}).',
      'import.passwordsSavedBulk': ' {count} passwords saved in Credential Manager.',
      'import.moreWarnings': 'There are {count} more warnings from the import.',
      'import.fileReadFailed': 'Failed to read file: {err}',

      'elevation.title': 'Run as Administrator?',
      'elevation.body':
        'SplitForti needs **Administrator** privileges to create the Wintun adapter, configure internal routes, and apply NRPT (DNS) rules.',
      'elevation.body2':
        'The app will close and reopen as Administrator. Windows will show a UAC prompt. You can also continue without Administrator to manage profiles and allowlists.',
      'elevation.exit': 'Exit',
      'elevation.later': 'Continue Without Administrator',
      'elevation.run': 'Run as Administrator',
      'elevation.rerunning': 'Restarting...',
      'elevation.exiting': 'Exiting...',

      'settings.title': 'Settings',
      'settings.subtitle':
        'Manage application preferences. Changes are saved to `%APPDATA%\\SplitForti\\settings.json`.',
      'settings.sectionGeneral': 'General',
      'settings.languageLabel': 'UI Language',
      'settings.languageHint':
        'The selected language is applied to the interface and saved as the backend preference when you click Save Settings.',
      'settings.sectionStartup': 'Startup & Window',
      'settings.startWithWindows': 'Start SplitForti with Windows',
      'settings.startWithWindowsHint':
        "Registers the app in the current user's Windows startup list (HKCU). Disabling removes the registry entry.",
      'settings.startMinimized': 'Start minimized to tray',
      'settings.startMinimizedHint':
        'Keeps the main window hidden on startup. The tray icon, status, and VPN service keep running.',
      'settings.closeToTray': 'Closing the window hides it to the tray',
      'settings.closeToTrayHint':
        'When disabled, closing the main window exits SplitForti after disconnecting the VPN.',
      'settings.sectionBehavior': 'Updates & Behavior',
      'settings.autoCheckUpdates': 'Check for updates automatically on startup',
      'settings.autoCheckUpdatesHint':
        'Manual update checks remain available from the sidebar.',
      'settings.notifications': 'Show desktop notifications',
      'settings.notificationsHint':
        'Used by connection, authentication, reconnect, and update notifications.',
      'settings.autoConnect': 'Connect automatically to the last profile on startup',
      'settings.autoConnectHint':
        'Uses the last profile that successfully started a session. Skipped when the profile, allowlist, or saved password is invalid.',
      'settings.autoReconnect': 'Reconnect automatically when the VPN drops',
      'settings.autoReconnectHint':
        'Retries with increasing delay (up to 5 attempts) after an unexpected drop. Stops when you click Disconnect VPN.',
      'settings.save': 'Save Settings',
      'settings.saving': 'Saving...',
      'settings.saved': 'Settings saved.',
      'settings.saveFailed': 'Failed to save settings: {err}',
      'settings.loadFailed': 'Failed to load settings: {err}',
      'settings.reloaded': 'Settings reloaded.',

      'backup.sectionTitle': 'Backup & Restore',
      'backup.intro':
        'Export profiles, the global allowlist, and relevant app settings to a versioned JSON file. Passwords, TOTP secrets, tokens, and Windows Credential Manager data are never exported.',
      'backup.export': 'Export Backup',
      'backup.exporting': 'Exporting...',
      'backup.exported': 'Backup exported: {filename}',
      'backup.exportedPath': 'Backup exported and saved to {path}',
      'backup.exportFailed': 'Failed to export backup: {err}',
      'backup.chooseFile': 'Choose Backup File',
      'backup.noFile': 'No backup file selected.',
      'backup.fileMeta': '{name} ({size} bytes)',
      'backup.modeLabel': 'Import Mode',
      'backup.modeMerge': 'Merge — keep existing profiles and allowlist entries',
      'backup.modeReplace': 'Replace — back up old files, then replace all data',
      'backup.modeNameMerge': 'Merge',
      'backup.modeNameReplace': 'Replace',
      'backup.preview': 'Preview Backup',
      'backup.previewing': 'Checking...',
      'backup.import': 'Import Backup',
      'backup.importing': 'Importing...',
      'backup.fileReadFailed': 'Failed to read backup file: {err}',
      'backup.invalidBackup': 'Invalid backup file: {err}',
      'backup.previewTitle': 'Backup Preview',
      'backup.previewMeta': 'Backup format v{version} • created by SplitForti {app}',
      'backup.previewSummary':
        '{added} profile(s) will be added, {updated} existing profile(s) updated, {routes} allowlist route(s) and {domains} allowlist domain(s) applied. Total profiles after import: {total}.',
      'backup.previewSettings': 'App settings will also be restored (language: {language}).',
      'backup.previewSettingsNone': 'This backup does not include app settings; current settings are kept.',
      'backup.previewProfiles': 'Profiles',
      'backup.previewSkipped': 'Skipped items ({count})',
      'backup.importResultTitle': 'Import Complete',
      'backup.importResult':
        'Import ({mode}) complete: {added} added, {updated} updated, {skipped} skipped. Total profiles: {total}; allowlist: {routes} route(s), {domains} domain(s).',
      'backup.importSettingsApplied': 'App settings from the backup were applied.',
      'backup.importSettingsKept': 'Current app settings were kept.',
      'backup.importBackupFiles': 'Automatic backups created before replace',
      'backup.importFailed': 'Failed to import backup: {err}',
      'backup.importToast': 'Backup imported: {added} added, {updated} updated, {skipped} skipped.',
      'backup.replaceConfirmTitle': 'Replace All Data?',
      'backup.replaceConfirmMessage':
        'Replace mode backs up the current profiles.json and settings.json first, then replaces all profiles, the global allowlist, and app settings with this backup. Credentials in Windows Credential Manager are not changed. Continue?',
      'backup.replaceConfirm': 'Replace Data',

      'confirm.title': 'Confirm',
      'confirm.ok': 'Delete',
    },

    id: {
      'app.subtitle': 'Split-tunnel VPN',
      'lang.label': 'Bahasa',
      'lang.switchAria': 'Bahasa aplikasi',
      'lang.en': 'English',
      'lang.id': 'Bahasa Indonesia',

      'nav.aria': 'Navigasi utama',
      'nav.dashboard': 'Dasbor',
      'nav.profiles': 'Profil',
      'nav.allowlist': 'Allowlist',
      'nav.logs': 'Log',
      'nav.settings': 'Pengaturan',

      'phase.disconnected': 'Terputus',
      'phase.connecting': 'Menghubungkan...',
      'phase.connected': 'Terhubung',
      'phase.disconnecting': 'Memutuskan...',

      'common.cancel': 'Batal',
      'common.close': 'Tutup',
      'common.reload': 'Muat Ulang',
      'common.delete': 'Hapus',
      'common.edit': 'Edit',
      'common.duplicate': 'Duplikat',
      'common.noData': 'Belum ada data.',
      'error.unknown': 'Kesalahan tidak diketahui',
      'error.tauriUnavailable': 'Jembatan Tauri tidak tersedia. Jalankan aplikasi melalui SplitForti.',
      'toast.dismiss': 'Tutup notifikasi',
      'toast.syncFailed': 'Gagal menyinkronkan status: {err}',
      'toast.loadAppInfoFailed': 'Gagal memuat info aplikasi: {err}',
      'toast.loadProfilesFailed': 'Gagal memuat daftar profil: {err}',
      'toast.loadAllowlistFailed': 'Gagal memuat allowlist global: {err}',
      'toast.loadLogsFailed': 'Gagal memuat log: {err}',
      'toast.clearLogsFailed': 'Gagal membersihkan log: {err}',
      'toast.listenFailed': 'Gagal mendaftarkan listener event: {err}',
      'toast.loadInitialFailed': 'Gagal memuat data awal: {err}',

      'sidebar.updateCheck': 'Periksa Pembaruan',

      'dashboard.title': 'Dasbor Koneksi',
      'dashboard.subtitle':
        'Akses halaman internal lewat VPN; halaman eksternal tetap memakai koneksi internet biasa.',
      'dashboard.profileLabel': 'Profil VPN',
      'status.disconnected.title': 'VPN belum terhubung',
      'status.disconnected.subtitle': 'Pilih profil lalu hubungkan untuk mengaktifkan rute dan DNS internal.',
      'connect.button': 'Hubungkan VPN',
      'step.prepare': 'Menyiapkan koneksi',
      'step.starting.label': 'Menjalankan OpenConnect',
      'step.authenticating.label': 'Autentikasi & verifikasi',
      'step.tunnel.label': 'Membentuk terowongan',
      'step.applying_routes.label': 'Menerapkan rute & DNS',
      'step.ready.label': 'Sesi siap',
      'step.starting.hint': 'Menjalankan proses openconnect dan menyiapkan kanal sesi.',
      'step.authenticating.hint': 'Menunggu autentikasi server; OTP/2FA diminta bila diperlukan.',
      'step.tunnel.hint': 'OpenConnect terhubung; menunggu detail rute dan DNS dari gateway.',
      'step.applying_routes.hint': 'Memasang rute split dan aturan NRPT.',
      'step.ready.hint': 'Rute split dan aturan NRPT sudah aktif.',
      'stat.ip': 'Alamat IP',
      'stat.interface': 'Interface',
      'stat.routes': 'Rute Internal',
      'stat.domains': 'Domain Internal',
      'dashboard.dnsTitle': 'DNS Internal',
      'dashboard.activeProfileTitle': 'Profil Aktif',
      'dashboard.routesTitleActive': 'Rute Internal Aktif',
      'dashboard.routesTitleGlobal': 'Target Rute Internal (Allowlist Global)',
      'dashboard.domainsTitleActive': 'Domain Internal Aktif',
      'dashboard.domainsTitleGlobal': 'Target Domain Internal (Allowlist Global)',
      'dashboard.noDnsConnected': 'Sesi tidak melaporkan DNS internal.',
      'dashboard.noActiveSession': 'Belum ada sesi aktif.',
      'dashboard.noRoutesSession': 'Sesi tidak melaporkan rute internal.',
      'dashboard.noRoutesGlobal': 'Allowlist global belum berisi rute IPv4. Atur di menu Allowlist.',
      'dashboard.noDomainsSession': 'Tidak ada domain internal aktif.',
      'dashboard.noDomainsGlobal': 'Allowlist global belum berisi domain internal. Atur di menu Allowlist.',
      'dashboard.routesTooltipSession': 'Rute IPv4 sesi aktif',
      'dashboard.routesTooltipGlobal': 'Target rute IPv4 dari allowlist global',
      'dashboard.domainsTooltipSession': 'Domain internal sesi aktif',
      'dashboard.domainsTooltipGlobal': 'Target domain internal dari allowlist global',

      'status.connectingTitle': 'Menghubungkan ke {name}...',
      'status.preparingConnection': 'Menyiapkan koneksi...',
      'status.promptWaiting': 'openconnect menunggu jawaban verifikasi Anda.',
      'status.connectedTitle': '{name} terhubung',
      'status.connectedSubtitle':
        'Halaman internal diarahkan lewat VPN; halaman eksternal tetap memakai koneksi internet biasa.',
      'status.disconnectingTitle': 'Memutuskan koneksi...',
      'status.disconnectingSubtitle': 'Menghentikan openconnect dan membersihkan rute serta aturan DNS internal.',
      'status.lastErrorSubtitle':
        'Koneksi sebelumnya berakhir dengan kesalahan. Periksa detail di bawah, lalu coba lagi.',
      'status.addProfile': 'Tambah Profil',
      'status.importConfig': 'Impor Konfigurasi',
      'status.disconnect': 'Putuskan VPN',
      'status.disconnectingButton': 'Memutuskan...',
      'status.sync': 'Sinkronkan',
      'status.syncTitle': 'Sinkronkan status dan info aplikasi dari backend',
      'status.waitingVerification': 'Menunggu jawaban verifikasi',
      'status.stepCounter': 'Langkah {current}/{total} - {label}',
      'status.errorTitle': 'Kesalahan',
      'status.warningsTitle': 'Peringatan ({count})',
      'reconnect.waitingTitle': 'Menunggu reconnect',
      'reconnect.waitingDetail':
        'Percobaan {attempt} dari {max} dalam {seconds} detik. Klik Putuskan VPN untuk menghentikan.',
      'reconnect.waitingNowDetail': 'Percobaan {attempt} dari {max} dimulai sekarang.',
      'reconnect.tryingTitle': 'Mencoba reconnect ke VPN...',
      'reconnect.tryingDetail': 'Percobaan {attempt} dari {max}.',
      'reconnect.failedTitle': 'Reconnect otomatis gagal',
      'reconnect.failedDetail':
        'Berhenti setelah {attempt} dari {max} percobaan. Hubungkan secara manual untuk mencoba lagi.',
      'reconnect.sidebarWaiting': 'Reconnect dalam {seconds} dtk',
      'reconnect.sidebarWaitingNow': 'Reconnect sekarang',
      'reconnect.sidebarTrying': 'Mencoba reconnect...',
      'reconnect.sidebarFailed': 'Reconnect gagal',
      'reconnect.cancel': 'Batalkan Reconnect',
      'reconnect.lastError': 'Kesalahan terakhir: {message}',
      'reconnect.toastWaiting':
        'VPN terputus. Mencoba reconnect dalam {seconds} detik (percobaan {attempt}/{max}).',
      'reconnect.toastWaitingNow':
        'VPN terputus. Mencoba reconnect sekarang (percobaan {attempt}/{max}).',
      'reconnect.toastFailed': 'Reconnect otomatis gagal setelah {attempt} dari {max} percobaan.',
      'prompt.kindVerify': 'Verifikasi',
      'prompt.answerAction': 'Jawab',

      'kv.profile': 'Profil',
      'kv.gateway': 'Gateway',
      'kv.username': 'Username',
      'kv.protocol': 'Protokol',
      'kv.phase': 'Fase',
      'kv.profileId': 'ID Profil',
      'kv.status': 'Status',
      'kv.noSession': 'Tidak ada sesi VPN aktif.',
      'kv.hint': 'Petunjuk',
      'kv.hintConnect': 'Pilih profil di atas lalu klik "Hubungkan VPN".',

      'meta.loading': 'Memuat info aplikasi.',
      'meta.version': 'Versi',
      'meta.config': 'Konfigurasi',
      'meta.runtime': 'Runtime',
      'meta.administrator': 'Administrator',
      'meta.yes': 'Ya',
      'meta.no': 'Tidak',
      'meta.sidecar': 'Sidecar',
      'meta.ready': 'Siap',
      'meta.incomplete': 'Belum lengkap',
      'meta.resourcesMissingTitle': 'Direktori resource tidak ditemukan',
      'meta.credentials': 'Kredensial',
      'banner.warning': 'Peringatan',
      'banner.error': 'Perhatian',
      'banner.notElevated':
        'SplitForti tidak berjalan sebagai Administrator. Klik "Jalankan sebagai Administrator" atau jalankan ulang aplikasi sebagai Administrator agar rute dan aturan DNS dapat diterapkan.',
      'banner.resourcesIncomplete':
        'Resource OpenConnect belum lengkap (openconnect.exe, wintun.dll, vpnc-script-win.js, splitforti-script.js).',
      'banner.checkedDir': 'Direktori yang diperiksa: {dir}',
      'banner.resourceDirNotFound': 'Direktori resource tidak ditemukan.',
      'banner.tauriUnavailable':
        'Jembatan Tauri tidak tersedia. Jalankan aplikasi melalui SplitForti, bukan dengan membuka index.html langsung di peramban.',

      'update.title': 'Pembaruan SplitForti',
      'update.checking': 'Memeriksa pembaruan terbaru di GitHub.',
      'update.sidebarUnavailable': 'Pembaruan tidak tersedia',
      'update.sidebarRunApp': 'Jalankan SplitForti untuk memeriksa pembaruan.',
      'update.restarting': 'Menjalankan ulang...',
      'update.sidebarRestartReady': 'Pembaruan siap dipasang.',
      'update.sidebarInstalling': 'Memasang pembaruan...',
      'update.sidebarPreparing': 'Menyiapkan pembaruan...',
      'update.sidebarChecking': 'Memeriksa...',
      'update.sidebarContacting': 'Menghubungi GitHub.',
      'update.sidebarAvailable': 'Pembaruan v{version} tersedia',
      'update.sidebarAvailableNote': 'Klik untuk melihat detail dan memasang.',
      'update.sidebarUpToDate': 'SplitForti sudah versi terbaru.',
      'update.sidebarErrorNote': 'Pembaruan belum dapat diperiksa. Klik untuk coba lagi.',
      'update.vpnWarning': 'Putuskan VPN terlebih dahulu sebelum memasang pembaruan.',
      'update.processing': 'Memproses pembaruan...',
      'update.install': 'Unduh & Pasang Pembaruan',
      'update.installedVersion': 'Versi terpasang',
      'update.loading': 'Memuat...',
      'update.modeLabel': 'Mode pembaruan',
      'update.modeInstaller': 'installer (NSIS)',
      'update.modePortable': 'portabel (satu berkas)',
      'update.latestMessage': 'SplitForti v{version} adalah versi terbaru yang tersedia.',
      'update.newVersion': 'Versi baru: v{version}',
      'update.released': 'Dirilis {date}',
      'update.releaseNotes': 'Catatan rilis:\n{notes}',
      'update.noNotes': 'Tidak ada catatan rilis.',
      'update.phase.downloading': 'Mengunduh pembaruan...',
      'update.phase.verifying': 'Memverifikasi tanda tangan...',
      'update.phase.installing': 'Menyiapkan pemasangan...',
      'update.phase.restarting': 'Menjalankan ulang aplikasi...',
      'update.phase.processing': 'Memproses pembaruan...',
      'update.downloaded': '{size} diunduh',
      'update.modeHint.default': 'Pembaruan diperiksa dari manifest latest.json bertanda tangan pada rilis GitHub.',
      'update.modeHint.installer':
        'Mode installer (NSIS): installer resmi diunduh, tanda tangannya diverifikasi, lalu pemasangan menggantikan versi lama dan SplitForti dijalankan ulang.',
      'update.modeHint.portable':
        'Mode portabel: executable baru ditulis di folder SplitForti dan diverifikasi tanda tangannya, lalu menggantikan executable lama saat aplikasi ditutup untuk dijalankan ulang. Folder executable harus dapat ditulis.',
      'update.recheck': 'Periksa Ulang',
      'update.close': 'Tutup',
      'update.toastAvailable': 'Pembaruan SplitForti v{version} tersedia.',
      'update.toastUpToDate': 'SplitForti sudah memakai versi terbaru.',
      'update.toastCheckFailed': 'Gagal memeriksa pembaruan: {err}',
      'update.toastPortableScheduled': 'SplitForti akan ditutup sebentar lalu dibuka ulang dengan versi baru.',
      'update.toastInstallerScheduled':
        'Installer pembaruan dijalankan. SplitForti akan ditutup lalu dijalankan ulang.',
      'update.exitFailed':
        'Pembaruan sudah disiapkan, tetapi aplikasi gagal ditutup otomatis: {err}. Tutup SplitForti secara manual untuk menyelesaikan pemasangan.',
      'update.unknownOutcome': 'Hasil pemasangan pembaruan tidak dikenal: {outcome}',
      'update.toastInstallFailed': 'Gagal memasang pembaruan: {err}',

      'title.connected': '{name} (Terhubung) - SplitForti',
      'title.connecting': 'Menghubungkan ke {name}... - SplitForti',
      'title.reconnecting': 'Mencoba reconnect... - SplitForti',
      'title.reconnectFailed': 'Reconnect gagal - SplitForti',

      'format.openfortivpn-config': 'OpenFortiVPN - berkas konfigurasi',
      'format.openfortivpn-cli': 'OpenFortiVPN - perintah CLI',
      'format.openconnect-config': 'OpenConnect - berkas konfigurasi',
      'format.openconnect-cli': 'OpenConnect - perintah CLI',
      'format.forticlient-xml': 'FortiClient - ekspor XML',
      'format.unknown': 'Tidak diketahui',

      'profiles.title': 'Profil VPN',
      'profiles.subtitle':
        'Kelola gateway dan kredensial tiap profil. Daftar halaman internal berlaku global di menu Allowlist.',
      'profiles.import': 'Impor Konfigurasi',
      'profiles.add': 'Tambah Profil',
      'profiles.connect': 'Hubungkan',
      'profiles.disconnectFirst': 'Putuskan sesi aktif terlebih dahulu',
      'profiles.connectTitle': 'Hubungkan memakai profil ini',
      'profiles.savedPassword': 'Password tersimpan',
      'profiles.noSavedPassword': 'Tanpa password tersimpan',
      'profiles.authGroup': 'Auth group',
      'profiles.dtlsOff': 'nonaktif',
      'profiles.certPresent': 'ada',
      'profiles.allowEmpty': 'Allowlist global kosong - atur halaman internal di menu Allowlist.',
      'profiles.allowShared': 'Allowlist global dipakai bersama',
      'profiles.routesCount.one': '{count} rute IPv4',
      'profiles.routesCount.other': '{count} rute IPv4',
      'profiles.domainsCount.one': '{count} domain internal',
      'profiles.domainsCount.other': '{count} domain internal',
      'profiles.emptyTitle': 'Belum ada profil VPN',
      'profiles.emptyBody':
        'Tambahkan profil secara manual atau impor konfigurasi openfortivpn/openconnect yang sudah ada. Daftar halaman internal (domain atau IP) yang boleh diakses lewat VPN berlaku global untuk semua profil dan diatur di menu Allowlist.',
      'profiles.deleteTitle': 'Hapus Profil',
      'profiles.deleteMessage':
        'Hapus profil "{name}"? Password tersimpan untuk profil ini juga akan dihapus. Sesi VPN yang sedang berjalan tidak terpengaruh.',
      'profiles.deleteConfirm': 'Hapus Profil',
      'profiles.deleted': 'Profil "{name}" dihapus.',
      'profiles.searchLabel': 'Cari',
      'profiles.searchPlaceholder': 'Nama, gateway, username, grup, atau tag',
      'profiles.filterGroup': 'Grup',
      'profiles.filterTag': 'Tag',
      'profiles.allGroups': 'Semua grup',
      'profiles.allTags': 'Semua tag',
      'profiles.sortBy': 'Urutkan',
      'profiles.sortOrder': 'Urutan kustom',
      'profiles.sortName': 'Nama (A-Z)',
      'profiles.sortLastUsed': 'Terakhir dipakai',
      'profiles.clearFilters': 'Hapus Filter',
      'profiles.filteredSummary': 'Menampilkan {shown} dari {total} profil',
      'profiles.noMatchTitle': 'Tidak ada profil yang cocok',
      'profiles.noMatchBody':
        'Tidak ada profil yang sesuai dengan pencarian atau filter saat ini. Hapus filter atau coba kata kunci lain.',
      'profiles.group': 'Grup',
      'profiles.tags': 'Tag',
      'profiles.lastUsed': 'Terakhir dipakai',
      'profiles.order': 'Urutan',
      'profiles.duplicateTitle': 'Duplikasi Profil',
      'profiles.duplicateMessage':
        'Duplikasi profil "{name}"? Profil baru dibuat dengan ID baru. Password/kredensial tersimpan tidak disalin; isi ulang password bila perlu.',
      'profiles.duplicateConfirm': 'Duplikasi Profil',
      'profiles.duplicated':
        'Profil "{name}" berhasil diduplikasi. Isi ulang password bila perlu.',

      'editor.addTitle': 'Tambah Profil',
      'editor.editTitle': 'Edit Profil',
      'editor.subtitleAdd':
        'Isi data gateway dan kredensial profil. Allowlist halaman internal diatur global di menu Allowlist.',
      'editor.subtitleEdit':
        'Perbarui pengaturan untuk "{name}". Allowlist halaman internal diatur global di menu Allowlist.',
      'editor.back': 'Kembali ke Daftar',
      'editor.save': 'Simpan Profil',
      'editor.saving': 'Menyimpan...',
      'editor.passwordSavedPlaceholder': 'Kosongkan untuk mempertahankan password tersimpan',
      'editor.passwordPlaceholder': 'Masukkan password (opsional)',
      'editor.passwordSavedHint':
        'Password tersimpan di Credential Manager. Isi hanya jika ingin mengganti password.',
      'editor.passwordNoSavedHint': 'Belum ada password tersimpan. Isi password bila ingin menyimpannya.',
      'editor.passwordHint':
        'Password tidak pernah disimpan di profiles.json; disimpan di Windows Credential Manager.',
      'editor.mtuError': 'MTU harus berupa angka antara 576 dan 1500.',
      'editor.orderError': 'Urutan harus berupa bilangan bulat 0 atau lebih.',
      'editor.toastUpdated': 'Profil berhasil diperbarui.',
      'editor.toastCreated': 'Profil berhasil disimpan.',

      'field.name': 'Nama Profil',
      'field.namePlaceholder': 'mis. Kantor Pusat',
      'field.protocol': 'Protokol',
      'field.gateway': 'Gateway',
      'field.gatewayPlaceholder': 'vpn.example.com:443 atau 103.229.164.113:10443',
      'field.gatewayHint': 'Host, host:port, atau URL. Port default 443 bila tidak ditulis.',
      'field.username': 'Username',
      'field.password': 'Password',
      'field.mtu': 'MTU',
      'field.mtuHint': 'Rentang 576-1500. Default 1354.',
      'field.cert': 'Pin Sertifikat Server',
      'field.certPlaceholder': 'pin-sha256:... atau 64 hex SHA-256',
      'field.certHint': 'Opsional. SHA-256 hex 64 karakter dikonversi menjadi `pin-sha256:`.',
      'field.authgroup': 'Auth Group',
      'field.optional': 'Opsional',
      'field.group': 'Grup',
      'field.groupPlaceholder': 'mis. Kantor Pusat',
      'field.groupHint': 'Opsional. Dipakai untuk filter profil.',
      'field.tags': 'Tag',
      'field.tagsPlaceholder': 'mis. kantor, produksi',
      'field.tagsHint': 'Pisahkan tag dengan koma.',
      'field.order': 'Urutan Tampilan',
      'field.orderPlaceholder': 'Otomatis',
      'field.orderHint':
        'Angka lebih kecil tampil lebih dulu. Biarkan 0 atau kosong agar profil baru diletakkan di akhir.',
      'field.noDtls': 'Nonaktifkan DTLS (`--no-dtls`)',
      'field.savePassword': 'Simpan password ke Windows Credential Manager',
      'editor.allowlistHint':
        'Allowlist halaman internal (domain, URL, IP, atau CIDR) berlaku global untuk semua profil dan diatur di menu **Allowlist**.',

      'allowlist.title': 'Allowlist Global',
      'allowlist.subtitle':
        'Daftar halaman internal (domain, URL, IP, atau CIDR) yang diakses lewat VPN. Berlaku untuk semua profil dan langsung dipakai saat menghubungkan.',
      'allowlist.label': 'Daftar Halaman Internal (Allowlist)',
      'allowlist.placeholder':
        '# Contoh:\n10.*\n192.168.*\n10.0.0.0/8\n10.1.2.3\ngitlab.example.com\n*.domain.com',
      'allowlist.hint':
        'Satu entri per baris: wildcard IPv4 (`10.*`, `10.1.*`, `192.168.*`, `10.1.2.*`), CIDR (`10.0.0.0/8`), IP tunggal, domain (`gitlab.example.com`), wildcard domain (`*.domain.com` atau `.domain.com`), atau URL. Baris berawalan `#` adalah komentar. Wildcard IPv4 seperti `10.*` dikonversi menjadi CIDR `10.0.0.0/8`.',
      'allowlist.previewTitle': 'Pratinjau Allowlist',
      'allowlist.save': 'Simpan Allowlist',
      'allowlist.saving': 'Menyimpan...',
      'allowlist.routesBadge.one': '{count} rute',
      'allowlist.routesBadge.other': '{count} rute',
      'allowlist.domainsBadge.one': '{count} domain',
      'allowlist.domainsBadge.other': '{count} domain',
      'allowlist.errorsBadge.one': '{count} error',
      'allowlist.errorsBadge.other': '{count} error',
      'allowlist.valid': 'valid',
      'allowlist.errors': 'Kesalahan',
      'allowlist.previewEmpty':
        'Belum ada entri allowlist. Tambahkan wildcard IPv4 (mis. 10.*), CIDR, IP, atau domain internal.',
      'allowlist.routesSection': 'Rute IPv4',
      'allowlist.domainsSection': 'Domain / Suffix',
      'allowlist.noRoutes': 'Belum ada rute IPv4.',
      'allowlist.noDomains': 'Belum ada domain internal.',
      'allowlist.reloaded':
        'Allowlist global dimuat ulang: {routes} rute IPv4, {domains} domain internal.',
      'allowlist.invalid': 'Allowlist belum valid: {error}',
      'allowlist.saved': 'Allowlist global disimpan ({routes} rute IPv4, {domains} domain internal).',

      'logs.title': 'Log Konsol',
      'logs.subtitle': 'Output `openconnect` dan pesan aplikasi. Buffer menyimpan 1000 entri terakhir.',
      'logs.clear': 'Bersihkan Log',
      'logs.filterAria': 'Filter stream log',
      'logs.filterAll': 'Semua',
      'logs.follow': 'Ikuti log terbaru',
      'logs.empty': 'Belum ada log. Log openconnect dan pesan aplikasi akan muncul di sini.',
      'logs.emptyFilter': 'Tidak ada log untuk stream "{filter}".',
      'logs.emptySearch': 'Tidak ada log yang cocok dengan "{query}" pada filter saat ini.',
      'logs.searchPlaceholder': 'Cari teks log...',
      'logs.searchAria': 'Cari teks log',
      'logs.count': 'Menampilkan {shown} dari {total}',
      'logs.paused': 'Auto-scroll dijeda',
      'logs.export': 'Simpan Log...',
      'logs.exporting': 'Menyimpan...',
      'logs.exported': 'Log diekspor: {filename}',
      'logs.exportedPath': 'Log diekspor dan disimpan ke {path}',
      'logs.exportFailed': 'Gagal mengekspor log: {err}',

      'diagnostics.title': 'Paket Diagnostics',
      'diagnostics.intro':
        'Buat paket teks berisi versi aplikasi, mode distribusi, status koneksi, info adapter/rute/NRPT ringkas, dan log yang sudah diredaksi. Tinjau ringkasan sebelum menyimpan.',
      'diagnostics.preview': 'Pratinjau Paket',
      'diagnostics.previewing': 'Menyiapkan...',
      'diagnostics.export': 'Simpan Diagnostics...',
      'diagnostics.exporting': 'Menyimpan...',
      'diagnostics.summaryTitle': 'Ringkasan Isi Paket',
      'diagnostics.distributionMode': 'Mode: {mode}',
      'diagnostics.redactionNote':
        'Redaksi otomatis diterapkan pada password, OTP, token, cookie, header Authorization, dan pola rahasia lain ({count} penggantian pada snapshot ini).',
      'diagnostics.appVersion': 'Versi Aplikasi',
      'diagnostics.connectionPhase': 'Status Koneksi',
      'diagnostics.activeProfile': 'Profil Aktif',
      'diagnostics.interface': 'Interface',
      'diagnostics.assignedIp': 'IP Diterima',
      'diagnostics.routes': 'Jumlah Rute',
      'diagnostics.nrptDomains': 'Domain NRPT',
      'diagnostics.dnsServers': 'Server DNS',
      'diagnostics.allowlist': 'Allowlist Global',
      'diagnostics.allowlistValue': '{routes} rute, {domains} domain',
      'diagnostics.logEntries': 'Entri Log',
      'diagnostics.systemProbe': 'Probe Adapter/Rute/NRPT',
      'diagnostics.available': 'Tersedia',
      'diagnostics.unavailable': 'Tidak tersedia',
      'diagnostics.sectionsCount': 'Bagian',
      'diagnostics.sections': 'Bagian yang Disertakan',
      'diagnostics.sectionItem': '{section}: {lines} baris, {bytes} byte',
      'diagnostics.sectionApplication': 'Aplikasi',
      'diagnostics.sectionConnection': 'Status Koneksi',
      'diagnostics.sectionAdapter': 'Adapter & Info Runtime',
      'diagnostics.sectionRoutes': 'Rute',
      'diagnostics.sectionNrpt': 'NRPT / DNS',
      'diagnostics.sectionAllowlist': 'Allowlist Global',
      'diagnostics.sectionLogs': 'Log',
      'diagnostics.sectionUnknown': 'Bagian',
      'diagnostics.none': '(tidak ada)',
      'diagnostics.previewFailed': 'Gagal menyiapkan pratinjau diagnostics: {err}',
      'diagnostics.exported': 'Diagnostics disimpan: {filename}',
      'diagnostics.exportedPath': 'Diagnostics disimpan ke {path}',
      'diagnostics.exportFailed': 'Gagal menyimpan diagnostics: {err}',

      'connect.title': 'Hubungkan VPN',
      'connect.activeSession': 'Masih ada sesi VPN yang aktif. Putuskan terlebih dahulu.',
      'connect.allowSummary': 'Allowlist global: {routes} rute IPv4, {domains} domain internal',
      'connect.allowEmpty': 'Allowlist global masih kosong - atur dulu di menu Allowlist',
      'connect.noUsername': 'tanpa username',
      'connect.savedPlaceholder': 'Kosongkan untuk memakai password tersimpan',
      'connect.savedHint':
        'Password tersimpan di Windows Credential Manager. Isi password baru hanya jika ingin menggantinya.',
      'connect.savedRememberHint':
        'Bila password baru diisi: centang agar disimpan, atau hapus centang untuk memakainya sekali saja (password tersimpan lama dihapus). Bila kolom dikosongkan, password tersimpan tetap dipakai.',
      'connect.passwordPlaceholder': 'Masukkan password VPN',
      'connect.noSavedHint': 'Belum ada password tersimpan untuk profil ini.',
      'connect.rememberHint':
        'Centang agar password disimpan ke Windows Credential Manager untuk pemakaian berikutnya.',
      'connect.preparing': 'Menyiapkan...',
      'connect.preflight':
        'Langkah 1/6 - Menyiapkan koneksi: memvalidasi profil, allowlist, kredensial, dan berkas rute...',
      'connect.profileNotFound': 'Profil tidak ditemukan. Muat ulang daftar profil.',
      'connect.passwordRequired': 'Password wajib diisi untuk profil yang belum memiliki password tersimpan.',
      'connect.submit': 'Hubungkan',
      'connect.savePassword': 'Simpan password ke Windows Credential Manager',

      'prompt.verifyTitle': 'Verifikasi Diperlukan',
      'prompt.otpTitle': 'Kode Verifikasi (OTP)',
      'prompt.label': 'Kode verifikasi',
      'prompt.hint': 'Jawaban dikirim langsung ke `openconnect` dan tidak dicatat ke log.',
      'prompt.cancel': 'Batalkan Koneksi',
      'prompt.submit': 'Kirim Jawaban',
      'prompt.messageFallback': 'Masukkan jawaban yang diminta.',
      'prompt.otpLabel': 'Kode OTP / token',
      'prompt.answerLabel': 'Jawaban',
      'prompt.otpPlaceholder': 'mis. 123456',
      'prompt.answerPlaceholder': 'Ketik jawaban',
      'prompt.enterAnswer': 'Masukkan jawaban terlebih dahulu.',
      'prompt.sending': 'Mengirim...',

      'import.title': 'Impor Konfigurasi',
      'import.intro':
        'Tempel isi konfigurasi **openfortivpn** / **openconnect**, perintah CLI-nya, atau ekspor XML **FortiClient**, atau pilih berkas dari komputer. Password yang ditemukan tidak ditampilkan di pratinjau.',
      'import.chooseFile': 'Pilih Berkas',
      'import.noFile': 'Belum ada berkas dipilih.',
      'import.content': 'Isi Konfigurasi',
      'import.hintLabel': 'Nama berkas / petunjuk format (opsional)',
      'import.hintPlaceholder': 'mis. vpn.conf',
      'import.exportPassword': 'Password ekspor FortiClient (opsional)',
      'import.exportPasswordPlaceholder': 'Khusus berkas XML FortiClient yang diekspor dengan password',
      'import.exportPasswordHint':
        'Dipakai untuk mendekripsi username / password tersimpan (EncX) pada ekspor XML FortiClient (`FCConfig -p`). Tidak disimpan sebagai password VPN.',
      'import.preview': 'Pratinjau',
      'import.multiHint':
        'Ekspor XML FortiClient dengan beberapa koneksi SSL-VPN: klik Pratinjau lalu Impor Semua Koneksi.',
      'import.saveAll': 'Impor Semua Koneksi',
      'import.saveAllCount': 'Impor Semua Koneksi ({count})',
      'import.saveProfile': 'Simpan Profil',
      'import.previewHead': 'Pratinjau Profil',
      'import.sectionSummary': 'Ringkasan Profil',
      'import.sectionCredentials': 'Kredensial',
      'import.sectionRoutes': 'Rute IPv4',
      'import.sectionDomains': 'Domain / Suffix Internal',
      'import.kvName': 'Nama',
      'import.kvCert': 'Pin sertifikat',
      'import.kvNoDtls': 'Nonaktifkan DTLS',
      'import.passwordFoundXml':
        'Password tersimpan berhasil didekripsi dari konfigurasi FortiClient. Password tidak ditampilkan di pratinjau dan hanya disimpan bila opsi di bawah dicentang.',
      'import.passwordFound':
        'Password ditemukan di konfigurasi. Password tidak ditampilkan di pratinjau dan hanya disimpan bila opsi di bawah dicentang.',
      'import.passwordNone':
        'Tidak ada password di konfigurasi. Anda dapat mengisinya lewat Edit Profil atau saat menghubungkan.',
      'import.noRoutesHint':
        'Tidak ada rute dari konfigurasi. Tambahkan lewat menu Allowlist agar halaman internal dapat diakses.',
      'import.noDomainsHint': 'Tidak ada domain internal dari konfigurasi.',
      'import.connectionName': 'Koneksi {index}',
      'import.connectionSelect': 'Koneksi VPN dalam berkas ({count})',
      'import.warningsTitle': 'Peringatan ({count})',
      'import.savePasswordCheckbox':
        'Simpan password dari konfigurasi ke Windows Credential Manager',
      'import.emptyContent': 'Tempel isi konfigurasi atau pilih berkas terlebih dahulu.',
      'import.processing': 'Memproses...',
      'import.previewFirst': 'Klik "Pratinjau" terlebih dahulu sebelum menyimpan profil.',
      'import.previewFirstAll': 'Klik "Pratinjau" terlebih dahulu sebelum mengimpor semua koneksi.',
      'import.importedOne': 'Profil "{name}" diimpor ({format}).',
      'import.passwordSavedSuffix': ' Password tersimpan di Credential Manager.',
      'import.finishedWarnings':
        'Impor selesai dengan {count} peringatan. Buka menu Allowlist untuk meninjau allowlist global dan Edit Profil untuk pengaturan.',
      'import.importing': 'Mengimpor...',
      'import.importedAll': '{count} koneksi diimpor ({format}).',
      'import.passwordsSavedBulk': ' {count} password tersimpan di Credential Manager.',
      'import.moreWarnings': 'Masih ada {count} peringatan lain saat impor.',
      'import.fileReadFailed': 'Gagal membaca berkas: {err}',

      'elevation.title': 'Jalankan sebagai Administrator?',
      'elevation.body':
        'SplitForti memerlukan hak **Administrator** untuk membuat adapter Wintun, mengatur rute internal, dan menerapkan aturan NRPT (DNS).',
      'elevation.body2':
        'Aplikasi akan ditutup lalu dibuka ulang sebagai Administrator. Windows akan menampilkan konfirmasi UAC. Anda juga dapat melanjutkan tanpa Administrator untuk mengelola profil dan allowlist.',
      'elevation.exit': 'Keluar',
      'elevation.later': 'Lanjut Tanpa Administrator',
      'elevation.run': 'Jalankan sebagai Administrator',
      'elevation.rerunning': 'Menjalankan ulang...',
      'elevation.exiting': 'Keluar...',

      'settings.title': 'Pengaturan',
      'settings.subtitle':
        'Kelola preferensi aplikasi. Perubahan disimpan ke `%APPDATA%\\SplitForti\\settings.json`.',
      'settings.sectionGeneral': 'Umum',
      'settings.languageLabel': 'Bahasa Antarmuka',
      'settings.languageHint':
        'Bahasa yang dipilih diterapkan ke antarmuka dan disimpan sebagai preferensi backend saat Anda menekan Simpan Pengaturan.',
      'settings.sectionStartup': 'Startup & Jendela',
      'settings.startWithWindows': 'Mulai SplitForti bersama Windows',
      'settings.startWithWindowsHint':
        'Mendaftarkan aplikasi ke daftar startup pengguna Windows saat ini (HKCU). Menonaktifkan opsi ini menghapus entri registry.',
      'settings.startMinimized': 'Mulai dalam keadaan minimized ke tray',
      'settings.startMinimizedHint':
        'Jendela utama tidak ditampilkan saat aplikasi dibuka. Ikon tray, status, dan layanan VPN tetap berjalan.',
      'settings.closeToTray': 'Menutup jendela menyembunyikannya ke tray',
      'settings.closeToTrayHint':
        'Bila dinonaktifkan, menutup jendela utama akan keluar dari SplitForti setelah memutuskan VPN.',
      'settings.sectionBehavior': 'Pembaruan & Perilaku',
      'settings.autoCheckUpdates': 'Periksa pembaruan secara otomatis saat aplikasi dibuka',
      'settings.autoCheckUpdatesHint':
        'Pemeriksaan pembaruan manual tetap tersedia di sidebar.',
      'settings.notifications': 'Tampilkan notifikasi desktop',
      'settings.notificationsHint':
        'Dipakai oleh notifikasi koneksi, autentikasi, reconnect, dan pembaruan.',
      'settings.autoConnect': 'Hubungkan otomatis ke profil terakhir saat aplikasi mulai',
      'settings.autoConnectHint':
        'Memakai profil terakhir yang berhasil memulai sesi. Dilewati bila profil, allowlist, atau password tersimpan tidak valid.',
      'settings.autoReconnect': 'Hubungkan ulang otomatis saat VPN terputus',
      'settings.autoReconnectHint':
        'Mencoba ulang dengan jeda bertambah (maksimal 5 percobaan) setelah koneksi putus mendadak. Berhenti saat Anda menekan Putuskan VPN.',
      'settings.save': 'Simpan Pengaturan',
      'settings.saving': 'Menyimpan...',
      'settings.saved': 'Pengaturan disimpan.',
      'settings.saveFailed': 'Gagal menyimpan pengaturan: {err}',
      'settings.loadFailed': 'Gagal memuat pengaturan: {err}',
      'settings.reloaded': 'Pengaturan dimuat ulang.',

      'backup.sectionTitle': 'Backup & Pemulihan',
      'backup.intro':
        'Ekspor profil, allowlist global, dan pengaturan aplikasi yang relevan ke berkas JSON berversi. Password, secret TOTP, token, dan data Windows Credential Manager tidak pernah diekspor.',
      'backup.export': 'Ekspor Backup',
      'backup.exporting': 'Mengekspor...',
      'backup.exported': 'Backup diekspor: {filename}',
      'backup.exportedPath': 'Backup diekspor dan disimpan ke {path}',
      'backup.exportFailed': 'Gagal mengekspor backup: {err}',
      'backup.chooseFile': 'Pilih Berkas Backup',
      'backup.noFile': 'Belum ada berkas backup dipilih.',
      'backup.fileMeta': '{name} ({size} byte)',
      'backup.modeLabel': 'Mode Impor',
      'backup.modeMerge': 'Gabung — pertahankan profil dan entri allowlist yang ada',
      'backup.modeReplace': 'Ganti — cadangkan berkas lama, lalu ganti semua data',
      'backup.modeNameMerge': 'Gabung',
      'backup.modeNameReplace': 'Ganti',
      'backup.preview': 'Pratinjau Backup',
      'backup.previewing': 'Memeriksa...',
      'backup.import': 'Impor Backup',
      'backup.importing': 'Mengimpor...',
      'backup.fileReadFailed': 'Gagal membaca berkas backup: {err}',
      'backup.invalidBackup': 'Berkas backup tidak valid: {err}',
      'backup.previewTitle': 'Pratinjau Backup',
      'backup.previewMeta': 'Format backup v{version} • dibuat oleh SplitForti {app}',
      'backup.previewSummary':
        '{added} profil akan ditambahkan, {updated} profil lama diperbarui, {routes} rute dan {domains} domain allowlist diterapkan. Total profil setelah impor: {total}.',
      'backup.previewSettings': 'Pengaturan aplikasi juga akan dipulihkan (bahasa: {language}).',
      'backup.previewSettingsNone': 'Backup ini tidak berisi pengaturan aplikasi; pengaturan saat ini dipertahankan.',
      'backup.previewProfiles': 'Profil',
      'backup.previewSkipped': 'Item dilewati ({count})',
      'backup.importResultTitle': 'Impor Selesai',
      'backup.importResult':
        'Impor ({mode}) selesai: {added} ditambah, {updated} diperbarui, {skipped} dilewati. Total profil: {total}; allowlist: {routes} rute, {domains} domain.',
      'backup.importSettingsApplied': 'Pengaturan aplikasi dari backup telah diterapkan.',
      'backup.importSettingsKept': 'Pengaturan aplikasi saat ini dipertahankan.',
      'backup.importBackupFiles': 'Cadangan otomatis yang dibuat sebelum penggantian',
      'backup.importFailed': 'Gagal mengimpor backup: {err}',
      'backup.importToast': 'Backup diimpor: {added} ditambah, {updated} diperbarui, {skipped} dilewati.',
      'backup.replaceConfirmTitle': 'Ganti Semua Data?',
      'backup.replaceConfirmMessage':
        'Mode ganti akan mencadangkan profiles.json dan settings.json saat ini terlebih dahulu, lalu mengganti semua profil, allowlist global, dan pengaturan aplikasi dengan isi backup ini. Kredensial di Windows Credential Manager tidak diubah. Lanjutkan?',
      'backup.replaceConfirm': 'Ganti Data',

      'confirm.title': 'Konfirmasi',
      'confirm.ok': 'Hapus',
    },
  };

  let current = DEFAULT_LANGUAGE;

  function normalizeLanguage(lang) {
    const value = String(lang || '').toLowerCase();
    if (value.startsWith('id')) return 'id';
    if (value.startsWith('en')) return 'en';
    return '';
  }

  function detectInitialLanguage() {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      const normalized = normalizeLanguage(saved);
      if (normalized) return normalized;
    } catch (_e) {
      /* localStorage dapat tidak tersedia */
    }
    const candidates = [];
    try {
      if (window.navigator) {
        if (Array.isArray(window.navigator.languages)) candidates.push(...window.navigator.languages);
        if (window.navigator.language) candidates.push(window.navigator.language);
      }
    } catch (_e) {
      /* abaikan */
    }
    for (const candidate of candidates) {
      const normalized = normalizeLanguage(candidate);
      if (normalized) return normalized;
    }
    return DEFAULT_LANGUAGE;
  }

  function interpolate(text, params) {
    if (!params || typeof text !== 'string') return text;
    return text.replace(/\{(\w+)\}/g, (match, name) =>
      Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match,
    );
  }

  function has(lang, key) {
    const table = MESSAGES[lang] || MESSAGES[DEFAULT_LANGUAGE];
    return Boolean(table && Object.prototype.hasOwnProperty.call(table, key));
  }

  function t(key, params) {
    const table = MESSAGES[current] || MESSAGES[DEFAULT_LANGUAGE];
    let value = table && Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined;
    if (value === undefined) {
      const fallback = MESSAGES[DEFAULT_LANGUAGE];
      value = fallback && Object.prototype.hasOwnProperty.call(fallback, key) ? fallback[key] : key;
    }
    return interpolate(value, params);
  }

  function tn(baseKey, count, params) {
    const number = Number(count) || 0;
    const suffix = number === 1 ? '.one' : '.other';
    const pluralKey = has(current, baseKey + suffix) ? baseKey + suffix : baseKey;
    return t(pluralKey, Object.assign({ count: number }, params || {}));
  }

  function getLanguage() {
    return current;
  }

  function setLanguage(lang) {
    const normalized = normalizeLanguage(lang) || DEFAULT_LANGUAGE;
    current = normalized;
    try {
      window.localStorage.setItem(STORAGE_KEY, normalized);
    } catch (_e) {
      /* abaikan */
    }
    return current;
  }

  current = detectInitialLanguage();

  window.SplitFortiI18n = {
    SUPPORTED: SUPPORTED.slice(),
    DEFAULT_LANGUAGE: DEFAULT_LANGUAGE,
    normalizeLanguage: normalizeLanguage,
    getLanguage: getLanguage,
    setLanguage: setLanguage,
    t: t,
    tn: tn,
    has: has,
    MESSAGES: MESSAGES,
  };
})();
