# SplitForti

[English](README.md) | **Bahasa Indonesia**

Aplikasi desktop Windows untuk mengelola VPN **OpenConnect** dengan **split tunnel** yang terkendali. Hanya halaman internal yang Anda daftarkan di **allowlist global** (wildcard IPv4 seperti `10.*`, domain/wildcard domain seperti `*.domain.com`, URL, IP, atau CIDR) yang diarahkan lewat VPN; sisa trafik internet tetap memakai koneksi biasa. Konfigurasi **openfortivpn**, **OpenConnect**, dan ekspor XML **FortiClient** (satu atau semua koneksi SSL-VPN) dapat diimpor dan dikonversi otomatis.

Dibangun dengan **Rust + Tauri v2** dan antarmuka web lokal tanpa langkah build Node.js.

## Fitur utama

- **Antarmuka dua bahasa** Inggris dan Indonesia. Pilih lewat tombol **EN/ID** di sidebar; pilihan disimpan dan dipakai lagi saat aplikasi dibuka berikutnya. Bila belum ada pilihan tersimpan, aplikasi memakai bahasa Indonesia jika bahasa peramban/Windows adalah Indonesia, dan Inggris jika lainnya.
- **Allowlist global** (berlaku untuk semua profil) dalam bentuk wildcard IPv4 (`10.*`, `192.168.*`, `10.1.2.*`), CIDR (`10.0.0.0/8`), IP (`10.1.2.3`), URL (`https://intranet.example.co.id/halaman`), domain (`gitlab.example.co.id`), atau suffix domain (`.example.co.id` / `*.domain.com`). Pola wildcard IPv4 dinormalisasi menjadi CIDR.
- **Split tunnel IPv4**: rute hanya untuk IP/CIDR terdaftar; domain diarahkan memakai **Windows NRPT** ke DNS internal yang diberikan VPN, lalu DNS server itu otomatis diberi rute `/32` lewat VPN.
- **Import otomatis** konfigurasi/CLI `openfortivpn`, konfigurasi/CLI `openconnect`, dan ekspor XML `FortiClient` (termasuk dekripsi nilai `EncX` dengan password ekspor serta konversi fingerprint sertifikat SHA-256 hex ke `pin-sha256:`). Ekspor XML FortiClient dengan beberapa koneksi SSL-VPN dapat diimpor sekaligus lewat **Impor Semua Koneksi**.
- **Autentikasi interaktif**: password dikirim lewat `stdin`, prompt OTP/2FA/challenge ditangkap dari output `openconnect` dan ditampilkan sebagai dialog.
- **Password aman** di Windows Credential Manager (lewat crate `keyring`); password/OTP tidak pernah ditulis ke profil JSON atau log.
- **Generator TOTP/2FA bawaan**: konfigurasi TOTP opsional per profil (secret Base32, issuer/account, 6–8 digit, periode 15–300 detik; default 6 digit/30 detik). Secret TOTP disimpan di Windows Credential Manager dengan kunci terpisah dari password dan tidak pernah ditulis ke `profiles.json`, log, backup, atau diagnostics; editor dapat menguji atau menghapusnya. Saat prompt OTP muncul, kode untuk profil terkait diisi otomatis dan tetap dapat diubah atau diisi manual.
- **Profil tersimpan** di `%APPDATA%\SplitForti\profiles.json`, dengan penulisan atomik.
- **Manajemen profil**: cari profil berdasarkan nama, gateway, username, grup, tag, auth group, atau protokol; filter berdasarkan grup atau tag; urutkan berdasarkan urutan kustom (angka kecil lebih dulu), nama (A-Z), atau terakhir dipakai; serta duplikasi profil dengan ID baru. Profil mendukung grup opsional, tag yang dipisahkan koma, urutan tampilan kustom, dan stempel waktu terakhir dipakai yang diperbarui otomatis setelah koneksi berhasil. Duplikasi tidak pernah menyalin password/rahasia tersimpan maupun konfigurasi TOTP (profil salinan mulai tanpa password tersimpan), preferensi pencarian/filter/urutan disimpan di `localStorage` (`splitforti.profileView`), dan berkas `profiles.json` lama tetap dimuat tanpa kehilangan data (profil lama mendapat urutan yang stabil).
- **Halaman Pengaturan** dengan preferensi yang disimpan secara atomik di `%APPDATA%\SplitForti\settings.json` dan nilai bawaan aman bila berkas belum ada atau rusak: bahasa antarmuka yang tersinkron dengan backend, mulai bersama Windows (`HKCU\...\Run`), mulai minimized ke tray (`--minimized`), cek pembaruan otomatis, perilaku tombol tutup ke tray, notifikasi, auto-connect, dan auto-reconnect.
- **Backup & pemulihan**: ekspor profil, allowlist global, dan pengaturan aplikasi yang relevan ke berkas JSON berversi (`splitforti-backup` v1) dari halaman Pengaturan; password, secret TOTP, token, `last_profile_id`, dan isi Windows Credential Manager tidak pernah diekspor (metadata TOTP dipertahankan hanya sebagai referensi, dan setelah impor secret perlu diisi ulang). Impor dengan mode **Gabung** (tambahkan profil baru, lewati duplikat berdasarkan nama/gateway/username, pertahankan entri lama) atau **Ganti** (otomatis mencadangkan `profiles.json` dan `settings.json` lama ke `%APPDATA%\SplitForti\backups` dengan stempel waktu sebelum mengganti semua data). Berkas rusak, format/versi asing, dan kesalahan skema ditolak tanpa mengubah data lama, serta entri yang dilewati dilaporkan. Setiap ekspor juga meninggalkan salinan di `%APPDATA%\SplitForti\backups` dan mengunduh berkas JSON-nya.
- **Kontrol log & diagnostics teredaksi**: cari log berdasarkan teks, filter berdasarkan stream (`app`/`stdout`/`stderr`), jeda auto-scroll, dan simpan log yang sudah disaring/diredaksi ke lokasi pilihan Anda lewat dialog Save native. Paket diagnostics (`splitforti-diagnostics` v1, teks biasa) menampilkan ringkasan isi terlebih dahulu—versi aplikasi, mode distribusi, status koneksi, info probe adapter/rute/NRPT ringkas, jumlah allowlist, dan entri log—sebelum disimpan. Password, OTP, token, cookie, header `Authorization`, dan pola rahasia lain diredaksi otomatis; menjeda/mengekspor log atau diagnostics tidak memengaruhi koneksi VPN.
- **Panel diagnostik jaringan & allowlist**: di tab **Log**, jalankan pemeriksaan read-only dengan timeout jelas untuk konektivitas TCP gateway, status adapter VPN, rute ke host, NRPT/DNS internal, dan resolusi domain. Panel ini juga menguji IP, domain, atau URL apa pun terhadap allowlist global dengan parser dan aturan routing yang sama seperti Connect (menampilkan aturan yang cocok serta apakah trafik memakai VPN atau DNS NRPT), memeriksa konflik proxy dari WinHTTP, WinINET, dan `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` (termasuk proxy lokal yang dapat membuat `git clone`/`curl` tertahan), serta menyalin laporan teredaksi. Bagian diagnostik jaringan yang sama ikut disertakan ke paket diagnostics yang disimpan. Panel tetap dapat dipakai saat VPN terputus dan tidak pernah mengubah konfigurasi sistem.
- **Auto-connect & auto-reconnect**: bila diaktifkan, saat aplikasi dibuka SplitForti otomatis menghubungkan profil terakhir yang berhasil memulai sesi asalkan profil, allowlist global, dan password tersimpan masih valid (bila tidak, dilewati dengan peringatan). Putus mendadak memicu hingga 5 percobaan reconnect dengan jeda eksponensial (3, 6, 12, 24, 48 detik); statusnya tampil di dasbor, sidebar, kotak peringatan, judul jendela, dan tooltip tray. Sleep/resume serta perubahan jaringan lokal memicu reconnect segera bila memungkinkan, sedangkan **Putuskan VPN** / **Batalkan Reconnect** menghentikan loop sampai connect manual berikutnya.
- **Sidecar OpenConnect terbundel di dalam executable** (OpenConnect 9.21 + DLL + `wintun.dll` + `vpnc-script-win.js` + `splitforti-script.js`), tanpa FortiClient dan tanpa WSL. Saat pertama dijalankan, arsip resource bawaan diekstrak otomatis ke `%LOCALAPPDATA%\SplitForti\resources\<versi>` sehingga distribusi portabel cukup satu berkas `splitforti.exe`.
- **System tray**, modal OTP, menu **Allowlist** global dengan pratinjau, konsol log, dan status koneksi real-time.
- **Aksi cepat tray & notifikasi native**: menu tray menampilkan status koneksi langsung dan menyediakan **Hubungkan/Putuskan** untuk profil terakhir (atau **Batalkan Reconnect** saat menunggu), tampilkan jendela, dan keluar, serta tetap bekerja ketika jendela utama tersembunyi. Notifikasi Windows native mengikuti bahasa aktif EN/ID untuk terhubung, terputus, gagal, prompt OTP/challenge, reconnect otomatis, dan pembaruan tersedia; klik notifikasi membuka jendela atau modal yang relevan. Notifikasi tidak pernah memuat password atau OTP, notifikasi ganda dicegah, dan menonaktifkan notifikasi desktop di Pengaturan akan menekan semua toast.
- **Keterangan langkah koneksi**: saat menghubungkan, modal menampilkan progres preflight (langkah 1/6) dan dasbor menampilkan panel enam langkah nyata (Menyiapkan koneksi, Menjalankan OpenConnect, Autentikasi & verifikasi, Membentuk terowongan, Menerapkan rute & DNS, Sesi siap) beserta detail tahap dari backend. Setelah koneksi dibatalkan/diputus, profil lain dapat langsung dihubungkan tanpa restart dan tombol modal kembali siap.
- **Pembaruan otomatis bertanda tangan** lewat manifest `latest.json` resmi Tauri updater di rilis GitHub, dengan dukungan dua mode distribusi: **installer NSIS** (`SplitForti_<versi>_x64-setup.exe`) dan **portabel satu berkas** (`splitforti.exe`). Periksa versi dari tombol **Periksa Pembaruan** di sidebar, lihat catatan rilis, unduh dengan bilah progres, lalu pasang dan jalankan ulang. Tanda tangan minisign dan versi yang ditandatangani diverifikasi sebelum berkas dipasang; pemasangan ditolak saat VPN terhubung.
- **UAC**: executable dibuka dengan manifest `asInvoker`; saat aplikasi dibuka muncul dialog konfirmasi **Jalankan sebagai Administrator?**. Bila dipilih, aplikasi dijalankan ulang lewat UAC (`runas`) agar dapat membuat adapter Wintun, rute, dan aturan NRPT. Anda juga dapat lanjut tanpa Administrator untuk mengelola profil/allowlist.

## Mulai cepat

Prasyarat untuk membangun dari source:

- Windows 10/11 x64
- Rust stable (`x86_64-pc-windows-msvc`)
- Visual Studio 2022 Build Tools (C++ workload)
- WebView2 Runtime (sudah tersedia di Windows 11)
- (opsional) Tauri CLI v2 untuk membuat installer: `cargo install tauri-cli --version "^2" --locked`

```powershell
# jalankan dalam mode pengembangan (konfirmasi Administrator muncul di aplikasi)
cargo run --manifest-path src-tauri/Cargo.toml

# atau membuat installer NSIS
cargo install tauri-cli --version "^2" --locked
cargo tauri build
```

Menjalankan pengujian:

```powershell
cargo test --manifest-path src-tauri/Cargo.toml
```

Membuat executable portabel satu berkas (tanpa Tauri CLI):

```powershell
cargo build --release --manifest-path src-tauri/Cargo.toml
```

Hasilnya `src-tauri/target/release/splitforti.exe` sudah memuat resource OpenConnect, DLL, `wintun.dll`, dan skrip. Salin satu berkas itu ke folder mana pun; saat pertama dijalankan resource diekstrak ke `%LOCALAPPDATA%\SplitForti\resources\<versi>`. `SPLITFORTI_RESOURCES` dan folder `resources\` di samping executable tetap dapat dipakai sebagai override manual.

Build installer menghasilkan berkas di `src-tauri/target/release/bundle/nsis/` (installer juga hanya menyalin executable karena resource sudah tertanam). Jalankan aplikasi hasil build, klik **Jalankan sebagai Administrator** pada dialog konfirmasi saat aplikasi dibuka lalu setujui prompt UAC (atau pilih **Lanjut Tanpa Administrator** untuk sekadar mengelola profil/allowlist), lalu:

1. Klik **Impor Konfigurasi** dan pilih berkas konfigurasi `openfortivpn`/`openconnect` atau ekspor XML `FortiClient`, atau klik **Tambah Profil**. Untuk XML FortiClient multi-koneksi, klik **Pratinjau** lalu **Impor Semua Koneksi (N)**.
2. Buka menu **Allowlist** dan isi daftar halaman internal global (satu entri per baris), misalnya:

   ```text
   10.*
   192.168.*
   .pln.co.id
   gitlab.pln.co.id
   ```

3. Simpan allowlist, simpan profil, isi password (centang simpan ke Credential Manager bila perlu).
4. Klik **Hubungkan VPN** (atau **Hubungkan** di kartu profil). Tombol menampilkan **Menyiapkan...** dengan progres langkah 1/6, lalu dasbor menampilkan panel langkah nyata selama menghubungkan hingga **Sesi siap**. Jika server meminta OTP, masukkan kode pada dialog yang muncul; bila profil memiliki secret TOTP tersimpan, kode diisi otomatis dan tetap dapat dimuat ulang atau diubah manual.
5. Klik **Putuskan VPN** untuk menghentikan VPN dan membersihkan aturan NRPT. Anda dapat langsung menghubungkan profil lain setelah status kembali **Terputus**.

## Pembaruan aplikasi dan rilis

SplitForti memeriksa pembaruan dari manifest statis Tauri updater:

```text
https://github.com/H-navi/split-forti/releases/latest/download/latest.json
```

Manifest memuat dua target:

| Target | Berkas | Dipakai oleh |
| --- | --- | --- |
| `windows-x86_64` | `SplitForti_<versi>_x64-setup.exe` | Aplikasi yang dipasang lewat installer NSIS (terdeteksi dari adanya `uninstall.exe` di folder aplikasi). Plugin menjalankan installer pasif `/passive /UPDATE` lalu NSIS menjalankan ulang aplikasi. |
| `windows-x86_64-portable` | `splitforti.exe` | Aplikasi portabel satu berkas. Executable baru ditulis ke `.SplitForti-<versi>-update.exe` di folder yang sama, lalu pembantu PowerShell menunggu proses lama berhenti, mengganti `splitforti.exe`, dan menjalankan ulang aplikasi. Folder executable harus dapat ditulis. |

Setiap artefak ditandatangani minisign dengan kunci privat updater proyek. Kunci publiknya tertanam di `src-tauri/tauri.conf.json` (`plugins.updater.pubkey`); kunci privat **tidak boleh** di-commit dan tersimpan lokal di `%USERPROFILE%\.tauri\splitforti.key`. Konfigurasi memakai `requireSignedVersion: true` sehingga komentar tepercaya berisi `version:<versi>` harus cocok dengan `version` di `latest.json`; manifest palsu tidak dapat memasangkan versi lebih tinggi dengan artefak lama.

### Membuat aset rilis

Naikkan versi yang sama di `src-tauri/Cargo.toml` dan `src-tauri/tauri.conf.json` (mis. `0.2.0`), commit, lalu jalankan skrip rilis:

```powershell
# kunci ada di %USERPROFILE%\.tauri\splitforti.key dan berpassword kosong
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 -Notes "Perbaikan koneksi dan fitur baru."
```

Skrip membangun installer NSIS (dengan `.sig` otomatis dari `createUpdaterArtifacts: true`) dan executable portabel, menandatangani ulang keduanya dengan `--app-version`, lalu menulis manifest ke `src-tauri/target/release/release-assets/`:

```text
latest.json
splitforti.exe + splitforti.exe.sig
SplitForti_<versi>_x64-setup.exe + SplitForti_<versi>_x64-setup.exe.sig
```

Bila kunci privat berpassword atau berada di lokasi lain, gunakan `-KeyPath` dan `-KeyPassword` (atau env `TAURI_SIGNING_PRIVATE_KEY_PATH`/`TAURI_SIGNING_PRIVATE_KEY` dan `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`). Untuk kunci baru:

```powershell
cargo tauri signer generate -w "$env:USERPROFILE\.tauri\splitforti.key" --ci -p ""
# salin isi .key.pub ke plugins.updater.pubkey di src-tauri/tauri.conf.json
```

Buat rilis GitHub dengan tag `v<versi>` (bukan prarilis/draf) dan unggah **semua** berkas di `release-assets/`:

```powershell
gh release create v0.2.0 src-tauri\target\release\release-assets\* --title "SplitForti v0.2.0" --notes-file catatan-rilis.md
```

Pastikan `latest.json` ikut terunggah karena endpoint `releases/latest/download/latest.json` hanya ditemukan pada rilis terbaru yang bukan prarilis. Bila kunci privat hilang, aplikasi yang sudah terpasang tidak dapat menerima pembaruan bertanda tangan dari kunci baru sampai pengguna memasang ulang versi yang memuat `pubkey` baru.

Catatan: build pengembangan (`cargo run`/debug) boleh memeriksa pembaruan, tetapi menolak pemasangan. Pemasangan juga menolak bila VPN tidak dalam keadaan **Terputus**.

## Format yang didukung saat impor

| Sumber | Contoh kunci/opsi | Catatan konversi |
| --- | --- | --- |
| openfortivpn config | `host`, `port`, `username`, `realm`, `password`, `trusted-cert`, `set-routes`, `set-dns` | `trusted-cert` hex 64 karakter → `pin-sha256:<base64>`; `no-routes`/`set-routes=0` tidak menambah rute default; tanpa `set-routes=0` dan tanpa allowlist, ditambahkan `0.0.0.0/0` agar perilaku full-tunnel asal tetap terjaga. |
| openfortivpn CLI | `openfortivpn vpn.example.com:10443 -u alice --trusted-cert ...` | Opsi utama dipetakan; `-c` tidak dibaca otomatis. |
| OpenConnect config | `protocol`, `server`, `user`, `servercert`, `authgroup`, `mtu`, `no-dtls` | `script`/`interface` diganti oleh engine SplitForti. |
| OpenConnect CLI | `openconnect --protocol=fortinet --no-dtls --servercert=pin-sha256:... --user=... vpn.example.com:10443` | Mendukung `--opsi=nilai`, `--opsi nilai`, dan `-u`. |
| FortiClient XML export | `<forticlient_configuration ...>` dengan `<server>`, `<username>EncX ...</username>`, `<preferred_dtls_tunnel>`, `Sslvpn\Tunnels\...` | Isi **Password ekspor FortiClient** untuk mendekripsi `EncX` (AES-128-CTR + PBKDF2-HMAC-SHA1, username UTF-8 dan password tersimpan UTF-16LE). Bila berkas memuat beberapa koneksi SSL-VPN, pilih satu koneksi untuk **Simpan Profil**, atau klik **Impor Semua Koneksi (N)** untuk mengimpor seluruh koneksi SSL-VPN yang valid sekaligus; koneksi IPsec dan gateway tidak valid dilewati dengan peringatan. Tambahkan halaman internal di menu **Allowlist**. |

Kunci allowlist opsional juga dikenali saat impor: `routes` / `split-routes` / `subnets` / `allowlist` untuk IP/CIDR dan `internal-domains` / `domains` / `split-dns` / `search-domains` untuk domain. Entri allowlist hasil impor digabung ke allowlist global (tanpa duplikat).

## Struktur proyek

```text
.
├── README.md                     # ikhtisar dan mulai cepat (English)
├── README.id.md                  # ikhtisar dan mulai cepat (Bahasa Indonesia)
├── scripts/
│   └── build-release.ps1         # build installer + portabel, tanda tangan, latest.json
├── src-tauri/
│   ├── Cargo.toml
│   ├── build.rs
│   ├── app.manifest              # asInvoker; elevasi lewat konfirmasi saat dibuka
│   ├── tauri.conf.json
│   ├── capabilities/default.json
│   ├── icons/
│   ├── resources/
│   │   ├── openconnect/          # openconnect.exe, DLL, wintun.dll, vpnc-script-win.js
│   │   └── scripts/              # splitforti-script.js (wrapper split tunnel)
│   ├── src/                      # backend Rust (termasuk update.rs)
│   └── tests/fixtures/           # fixture pengujian skrip
└── ui/                           # frontend statis (HTML/CSS/JS; i18n.js untuk Inggris/Indonesia)
```

## Keamanan dan batasan

- Aplikasi menanyakan konfirmasi Administrator saat dibuka; tanpa hak Administrator, koneksi VPN ditolak oleh preflight (elevasi diperiksa sebelum menghubungkan).
- Hanya IPv4 yang didukung untuk rute split dan DNS internal. IPv6 dari server dinonaktifkan pada adapter VPN agar tidak mengambil alih default route.
- Server certificate pin sangat disarankan. Tanpa pin, `openconnect` memakai validasi CA sistem.
- Domain internal membutuhkan DNS internal yang dikirim server VPN. Jika server tidak mengirim DNS dan tidak ada IP/CIDR, koneksi dianggap gagal (tidak pernah jatuh diam-diam ke full tunnel).
- `openconnect.exe` dihentikan dengan terminate saat **Putuskan VPN**; OS menghancurkan adapter Wintun beserta rutenya. Aturan NRPT dan rute host gateway dibersihkan oleh aplikasi. Sisa aturan akibat crash dibersihkan saat aplikasi dimulai kembali.
- Pembaruan hanya dipasang setelah tanda tangan minisign dan versi bertanda tangan diverifikasi terhadap kunci publik bawaan aplikasi; manifest diunduh lewat HTTPS. Mode portabel menulis executable sementara di folder aplikasi (bukan folder temp pengguna) dan menjalankan pembantu PowerShell lewat `-EncodedCommand`, sehingga tidak memakai skrip temp yang dapat diubah. Mode portabel membutuhkan folder executable yang dapat ditulis; bila tidak, gunakan installer NSIS.
