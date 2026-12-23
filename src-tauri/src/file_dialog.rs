//! Dialog simpan berkas native dan penulisan teks ekspor.
//!
//! Hanya dipakai untuk ekspor log/diagnostics yang dibuat backend. Nama berkas
//! selalu dibersihkan menjadi basename sebelum dialog ditampilkan.

use std::fs;
use std::path::{Path, PathBuf};

/// Ambil basename aman dari nama berkas usulan UI.
pub fn sanitize_filename(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Nama berkas ekspor kosong.".into());
    }
    let candidate = Path::new(trimmed)
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::trim)
        .filter(|name| !name.is_empty() && *name != "." && *name != "..")
        .ok_or_else(|| "Nama berkas ekspor tidak valid.".to_string())?;
    if candidate
        .chars()
        .any(|ch| ch == '/' || ch == '\\' || ch.is_control())
    {
        return Err("Nama berkas ekspor tidak valid.".into());
    }
    Ok(candidate.to_string())
}

/// Buka dialog simpan native dan kembalikan path pilihan pengguna.
/// `Ok(None)` berarti pengguna membatalkan dialog.
pub fn pick_save_path(default_name: &str, title: &str) -> Result<Option<PathBuf>, String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::UI::Controls::Dialogs::{
            CommDlgExtendedError, GetSaveFileNameW, OFN_EXPLORER, OFN_NOCHANGEDIR,
            OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
        };

        let filter: Vec<u16> = "Text files (*.txt;*.log)\0*.txt;*.log\0All files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let ext = if default_name.to_ascii_lowercase().ends_with(".log") {
            "log\0"
        } else {
            "txt\0"
        };
        let ext_wide: Vec<u16> = ext.encode_utf16().collect();
        let title_wide: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        let mut file_buffer: Vec<u16> = vec![0; 32_768];
        let max_units = file_buffer.len() - 1;
        for (slot, unit) in file_buffer
            .iter_mut()
            .take(max_units)
            .zip(default_name.encode_utf16().chain(std::iter::once(0)))
        {
            *slot = unit;
        }

        let mut dialog = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            lpstrFilter: filter.as_ptr(),
            nFilterIndex: 1,
            lpstrFile: file_buffer.as_mut_ptr(),
            nMaxFile: file_buffer.len() as u32,
            lpstrTitle: title_wide.as_ptr(),
            Flags: OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR,
            lpstrDefExt: ext_wide.as_ptr(),
            ..Default::default()
        };

        let ok = unsafe { GetSaveFileNameW(&mut dialog) };
        if ok == 0 {
            let code = unsafe { CommDlgExtendedError() };
            if code == 0 {
                return Ok(None);
            }
            return Err(format!("Dialog simpan gagal (kode {code})."));
        }
        let end = file_buffer
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(file_buffer.len());
        if end == 0 {
            return Ok(None);
        }
        let path = std::ffi::OsString::from_wide(&file_buffer[..end]);
        let path = PathBuf::from(path);
        if path.as_os_str().is_empty() {
            Ok(None)
        } else {
            Ok(Some(path))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (default_name, title);
        Err("Dialog simpan hanya tersedia di Windows.".into())
    }
}

/// Tulis konten UTF-8 ke lokasi pilihan pengguna melalui dialog simpan.
/// Mengembalikan `Ok(None)` bila dialog dibatalkan.
pub fn save_text_with_dialog(
    filename: &str,
    content: &str,
    title: &str,
) -> Result<Option<PathBuf>, String> {
    let filename = sanitize_filename(filename)?;
    let Some(path) = pick_save_path(&filename, title)? else {
        return Ok(None);
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.is_dir() {
            return Err(format!(
                "Folder tujuan tidak ditemukan: '{}'.",
                parent.display()
            ));
        }
    }
    fs::write(&path, content.as_bytes())
        .map_err(|e| format!("Gagal menulis berkas '{}': {e}", path.display()))?;
    Ok(Some(path))
}

/// Tulis konten ke path tertentu (tanpa dialog); dipakai unit test.
#[cfg(test)]
pub fn write_text_file(path: &Path, content: &str) -> Result<(), String> {
    fs::write(path, content.as_bytes())
        .map_err(|e| format!("Gagal menulis berkas '{}': {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn sanitizes_export_filename() {
        assert_eq!(
            sanitize_filename("splitforti-logs-1.txt").unwrap(),
            "splitforti-logs-1.txt"
        );
        assert_eq!(
            sanitize_filename(r"C:\Users\user\Downloads\splitforti-logs-1.txt").unwrap(),
            "splitforti-logs-1.txt"
        );
        assert_eq!(
            sanitize_filename("../../etc/passwd").unwrap(),
            "passwd"
        );
        for bad in ["", "   ", ".", "..", "C:\\", "a\u{0000}b"] {
            assert!(sanitize_filename(bad).is_err(), "harus ditolak: {bad:?}");
        }
    }

    #[test]
    fn write_text_file_round_trips_utf8() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("export.txt");
        write_text_file(&path, "SplitForti — ekspor\nbaris kedua\n").unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "SplitForti — ekspor\nbaris kedua\n"
        );
    }
}
