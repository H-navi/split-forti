fn main() {
    // Resource dasar (ikon + version info) disematkan ke semua target oleh tauri-build,
    // tetapi tanpa manifest agar binary test tidak ikut meminta elevasi Administrator.
    let windows = tauri_build::WindowsAttributes::new_without_app_manifest();
    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
        .expect("gagal menjalankan tauri-build");

    // Manifest `requireAdministrator` hanya disematkan ke binary utama `splitforti`.
    // Dengan begitu `cargo test` tetap bisa dijalankan dari shell non-elevated.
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
