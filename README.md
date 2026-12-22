# SplitForti

Aplikasi desktop Windows untuk mengelola VPN **OpenConnect** dengan **split tunnel** yang terkendali. Hanya halaman internal yang Anda daftarkan di **allowlist global** (wildcard IPv4 seperti `10.*`, domain/wildcard domain seperti `*.domain.com`, URL, IP, atau CIDR) yang diarahkan lewat VPN; sisa trafik internet tetap memakai koneksi biasa. Konfigurasi **openfortivpn**, **OpenConnect**, dan ekspor XML **FortiClient** (satu atau semua koneksi SSL-VPN) dapat diimpor dan dikonversi otomatis.

Dibangun dengan **Rust + Tauri v2** dan antarmuka web lokal tanpa langkah build Node.js.

## Fitur utama

- **Allowlist global** (berlaku untuk semua profil) dalam bentuk wildcard IPv4 (`10.*`, `192.168.*`, `10.1.2.*`), CIDR (`10.0.0.0/8`), IP (`10.1.2.3`), URL (`https://intranet.example.co.id/halaman`), domain (`gitlab.example.co.id`), atau suffix domain (`.example.co.id` / `*.domain.com`). Pola wildcard IPv4 dinormalisasi menjadi CIDR.
- **Split tunnel IPv4**: rute hanya untuk IP/CIDR terdaftar; domain diarahkan memakai **Windows NRPT** ke DNS internal yang diberikan VPN, lalu DNS server itu otomatis diberi rute `/32` lewat VPN.
- **Import otomatis** konfigurasi/CLI `openfortivpn`, `openconnect`, dan ekspor XML `FortiClient` (termasuk dekripsi nilai `EncX` dengan password ekspor serta konversi fingerprint sertifikat SHA-256 hex ke `pin-sha256:`). Ekspor XML FortiClient dengan beberapa koneksi SSL-VPN dapat diimpor sekaligus lewat **Impor Semua Koneksi**.
- **Autentikasi interaktif**: password dikirim lewat `stdin`, prompt OTP/2FA/challenge ditangkap dari output `openconnect` dan ditampilkan sebagai dialog.
- **Password aman** di Windows Credential Manager (lewat crate `keyring`); password/OTP tidak pernah ditulis ke profil JSON atau log.
- **Profil tersimpan** di `%APPDATA%\SplitForti\profiles.json`, dengan penulisan atomik.
- **Sidecar OpenConnect terbundel di dalam executable** (OpenConnect 9.21 + DLL + `wintun.dll` + `vpnc-script-win.js` + `splitforti-script.js`), tanpa FortiClient dan tanpa WSL. Saat pertama dijalankan, arsip resource bawaan diekstrak otomatis ke `%LOCALAPPDATA%\SplitForti\resources\<versi>` sehingga distribusi portabel cukup satu berkas `splitforti.exe`.
- **System tray**, modal OTP, menu **Allowlist** global dengan pratinjau, konsol log, dan status koneksi real-time.
- **Keterangan langkah koneksi**: saat menghubungkan, modal menampilkan progres preflight (langkah 1/6) dan dasbor menampilkan panel enam langkah nyata (Menyiapkan koneksi, Menjalankan OpenConnect, Autentikasi & verifikasi, Membentuk terowongan, Menerapkan rute & DNS, Sesi siap) beserta detail tahap dari backend. Setelah koneksi dibatalkan/diputus, profil lain dapat langsung dihubungkan tanpa restart dan tombol modal kembali siap.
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

1. Klik **Impor Konfigurasi** dan pilih berkas konfigurasi `openfortivpn`/`openconnect` atau ekspor XML `FortiClient`, atau klik **Baru**. Untuk XML FortiClient multi-koneksi, klik **Pratinjau** lalu **Impor Semua Koneksi (N)**.
2. Buka menu **Allowlist** dan isi daftar halaman internal global (satu entri per baris), misalnya:

   ```text
   10.*
   192.168.*
   .pln.co.id
   gitlab.pln.co.id
   ```

3. Simpan allowlist, simpan profil, isi password (centang simpan ke Credential Manager bila perlu).
4. Klik **Hubungkan**. Tombol menampilkan **Menyiapkan…** dengan progres langkah 1/6, lalu dasbor menampilkan panel langkah nyata selama **Menghubungkan** hingga **Sesi siap**. Jika server meminta OTP, masukkan kode pada dialog yang muncul.
5. Klik **Putuskan** untuk menghentikan VPN dan membersihkan aturan NRPT. Anda dapat langsung menghubungkan profil lain setelah status kembali **Terputus**.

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
├── README.md                     # ikhtisar dan mulai cepat
├── docs/                         # dokumen proyek (tidak dilacak Git)
│   ├── ANALISIS-KEBUTUHAN.md     # analisis kebutuhan dan keputusan desain
│   ├── ARSITEKTUR.md             # arsitektur, kontrak data, alur, keamanan
│   ├── RENCANA-IMPLEMENTASI.md   # rencana bertahap dan status
│   ├── PANDUAN-PENGGUNA.md       # panduan pemakaian dan troubleshooting
│   └── THIRD-PARTY-NOTICES.md    # lisensi komponen pihak ketiga
└── src-tauri/
    ├── Cargo.toml
    ├── build.rs
    ├── app.manifest              # asInvoker; elevasi lewat konfirmasi saat dibuka
    ├── tauri.conf.json
    ├── capabilities/default.json
    ├── icons/
    ├── resources/
    │   ├── openconnect/          # openconnect.exe, DLL, wintun.dll, vpnc-script-win.js
    │   └── scripts/              # splitforti-script.js (wrapper split tunnel)
    ├── src/                      # backend Rust
    └── tests/fixtures/           # fixture pengujian skrip
└── ui/                           # frontend statis (HTML/CSS/JS)
```

Folder `/docs/` (berisi dokumen proyek dan berkas referensi) serta `/paket-openconnect-split/` tidak dilacak Git (lihat `.gitignore`).

## Keamanan dan batasan

- Aplikasi menanyakan konfirmasi Administrator saat dibuka; tanpa hak Administrator, koneksi VPN ditolak oleh preflight (elevasi diperiksa sebelum menghubungkan).
- Hanya IPv4 yang didukung untuk rute split dan DNS internal. IPv6 dari server dinonaktifkan pada adapter VPN agar tidak mengambil alih default route.
- Server certificate pin sangat disarankan. Tanpa pin, `openconnect` memakai validasi CA sistem.
- Domain internal membutuhkan DNS internal yang dikirim server VPN. Jika server tidak mengirim DNS dan tidak ada IP/CIDR, koneksi dianggap gagal (tidak pernah jatuh diam-diam ke full tunnel).
- `openconnect.exe` dihentikan dengan terminate saat **Putuskan**; OS menghancurkan adapter Wintun beserta rutenya. Aturan NRPT dan rute host gateway dibersihkan oleh aplikasi. Sisa aturan akibat crash dibersihkan saat aplikasi dimulai kembali.