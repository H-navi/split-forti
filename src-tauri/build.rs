use std::fs;
use std::path::{Path, PathBuf};

/// Kumpulkan semua berkas di bawah `dir` secara rekursif dengan urutan stabil.
fn collect_resource_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("gagal membaca direktori resource '{}': {e}", dir.display()))
        .map(|entry| entry.expect("gagal membaca entri resource"))
        .collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_resource_files(root, &path, out);
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .expect("berkas resource harus berada di bawah folder resources");
            let name = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            out.push((name, path));
        }
    }
}

/// Kemas `resources/` menjadi `resources.zip` di `OUT_DIR` agar dapat
/// disematkan ke executable lewat `include_bytes!` (lihat `paths.rs`).
fn pack_resources() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let resources_dir = manifest_dir.join("resources");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let zip_path = out_dir.join("resources.zip");

    println!("cargo:rerun-if-changed={}", resources_dir.display());

    let mut files = Vec::new();
    collect_resource_files(&resources_dir, &resources_dir, &mut files);
    assert!(
        !files.is_empty(),
        "folder resources kosong: {}",
        resources_dir.display()
    );

    let file = fs::File::create(&zip_path).expect("gagal membuat arsip resource");
    let mut writer = zip::ZipWriter::new(file);
    for (name, path) in files {
        println!("cargo:rerun-if-changed={}", path.display());
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        writer
            .start_file(&name, options)
            .unwrap_or_else(|e| panic!("gagal menulis entri '{name}' ke arsip resource: {e}"));
        let mut source = fs::File::open(&path)
            .unwrap_or_else(|e| panic!("gagal membuka berkas resource '{}': {e}", path.display()));
        std::io::copy(&mut source, &mut writer)
            .unwrap_or_else(|e| panic!("gagal mengemas berkas resource '{}': {e}", path.display()));
    }
    writer.finish().expect("gagal menyelesaikan arsip resource");
}

fn main() {
    // Kemas resource sidecar ke arsip yang akan disematkan ke executable.
    pack_resources();

    // Resource dasar (ikon + version info) disematkan ke semua target oleh tauri-build,
    // tetapi tanpa manifest agar binary test tidak ikut memuat manifest aplikasi.
    let windows = tauri_build::WindowsAttributes::new_without_app_manifest();
    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
        .expect("gagal menjalankan tauri-build");

    // Manifest aplikasi (`asInvoker`; elevasi lewat konfirmasi saat dibuka)
    // hanya disematkan ke binary utama `splitforti`.
    println!("cargo:rerun-if-changed=app.manifest");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
        let rc_path = out_dir.join("splitforti-manifest.rc");
        let manifest = include_str!("app.manifest");
        let mut rc = String::from("1 24\n{\n");
        for line in manifest.lines() {
            rc.push_str("\" ");
            rc.push_str(&line.replace('"', "\"\""));
            rc.push_str(" \"\n");
        }
        rc.push_str("}\n");
        std::fs::write(&rc_path, rc).expect("gagal menulis resource manifest");

        embed_resource::compile_for(&rc_path, ["splitforti"], embed_resource::NONE)
            .manifest_required()
            .expect("gagal menyematkan manifest aplikasi");
    }
}
