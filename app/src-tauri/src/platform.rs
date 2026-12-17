//! Windows integration: Windows Hello, history-excluded clipboard with auto-clear,
//! screen-capture exclusion and workstation-lock detection. Non-Windows builds get no-op stubs.

#[cfg(windows)]
mod imp {
    use windows::core::{factory, HSTRING, PCWSTR};
    use windows::Foundation::IAsyncOperation;
    use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability};
    use windows::Win32::Foundation::{HANDLE, HGLOBAL, HWND};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use windows::Win32::System::StationsAndDesktops::{CloseDesktop, OpenInputDesktop, DESKTOP_CONTROL_FLAGS, DESKTOP_SWITCHDESKTOP};
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
    use windows::Win32::UI::WindowsAndMessaging::{SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE};

    const CF_UNICODETEXT: u32 = 13;

    pub fn hello_available() -> bool {
        UserConsentVerifier::CheckAvailabilityAsync()
            .and_then(|op| op.get())
            .map(|a| a == UserConsentVerifierAvailability::Available)
            .unwrap_or(false)
    }

    /// Shows the Windows Hello prompt (face / fingerprint / Windows PIN) owned by our window.
    pub fn hello_verify(hwnd: isize, message: &str) -> Result<bool, String> {
        let interop = factory::<UserConsentVerifier, IUserConsentVerifierInterop>().map_err(|e| e.to_string())?;
        let op: IAsyncOperation<UserConsentVerificationResult> = unsafe {
            interop
                .RequestVerificationForWindowAsync(HWND(hwnd as _), &HSTRING::from(message))
                .map_err(|e| e.to_string())?
        };
        Ok(op.get().map_err(|e| e.to_string())? == UserConsentVerificationResult::Verified)
    }

    unsafe fn put(format: u32, bytes: &[u8]) -> bool {
        let Ok(h) = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)) else { return false };
        let p = GlobalLock(h) as *mut u8;
        if p.is_null() {
            return false;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
        let _ = GlobalUnlock(h);
        // ownership of the memory passes to the clipboard on success
        SetClipboardData(format, HANDLE(h.0)).is_ok()
    }

    fn reg(name: &str) -> u32 {
        let w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        unsafe { RegisterClipboardFormatW(PCWSTR(w.as_ptr())) }
    }

    fn open_clipboard() -> bool {
        for _ in 0..10 {
            if unsafe { OpenClipboard(HWND::default()) }.is_ok() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
        false
    }

    /// Puts text on the clipboard marked so Windows clipboard history (Win+V), cloud clipboard
    /// and clipboard monitors skip it. Returns the clipboard sequence number after the write.
    pub fn copy_secret(text: &str) -> Result<u32, String> {
        if !open_clipboard() {
            return Err("Clipboard is busy".into());
        }
        let ok = unsafe {
            let _ = EmptyClipboard();
            let mut w: Vec<u16> = text.encode_utf16().collect();
            w.push(0);
            let bytes = std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 2);
            let ok = put(CF_UNICODETEXT, bytes);
            let zero = 0u32.to_le_bytes();
            put(reg("ExcludeClipboardContentFromMonitorProcessing"), &zero);
            put(reg("CanIncludeInClipboardHistory"), &zero);
            put(reg("CanUploadToCloudClipboard"), &zero);
            // wipe our UTF-16 copy
            for c in w.iter_mut() {
                std::ptr::write_volatile(c, 0);
            }
            let _ = CloseClipboard();
            ok
        };
        if ok {
            Ok(unsafe { GetClipboardSequenceNumber() })
        } else {
            Err("Could not write to clipboard".into())
        }
    }

    /// Empties the clipboard only if nothing else was copied since our write. Returns false if
    /// another program kept the clipboard open, so the caller can try again.
    pub fn clear_if_unchanged(seq: u32) -> bool {
        if !open_clipboard() {
            return false;
        }
        // checked while we hold the clipboard, so nothing can be copied in between
        unsafe {
            if GetClipboardSequenceNumber() == seq {
                let _ = EmptyClipboard();
            }
            let _ = CloseClipboard();
        }
        true
    }

    pub fn clear_clipboard_now() {
        if open_clipboard() {
            unsafe {
                let _ = EmptyClipboard();
                let _ = CloseClipboard();
            }
        }
    }

    /// Black-out the window in screenshots, screen recordings and screen sharing.
    pub fn set_capture_protection(hwnd: isize, on: bool) -> bool {
        unsafe { SetWindowDisplayAffinity(HWND(hwnd as _), if on { WDA_EXCLUDEFROMCAPTURE } else { WDA_NONE }).is_ok() }
    }

    /// True while the Windows lock screen (Win+L) or secure desktop is showing.
    pub fn workstation_locked() -> bool {
        match unsafe { OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_SWITCHDESKTOP) } {
            Ok(h) => {
                let _ = unsafe { CloseDesktop(h) };
                false
            }
            Err(_) => true,
        }
    }

    /// (volume serial, file index): the same for every spelling of one file or folder, including
    /// \\localhost\C$ shares and hard links. None if it does not exist.
    pub fn file_id(path: &std::path::Path) -> Option<(u32, u64)> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS};
        // access 0 = attributes only; backup semantics lets folders be opened too
        let f = std::fs::OpenOptions::new().access_mode(0).custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0).open(path).ok()?;
        let mut i = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(HANDLE(f.as_raw_handle()), &mut i) }.ok()?;
        let index = (u64::from(i.nFileIndexHigh) << 32) | u64::from(i.nFileIndexLow);
        (index != 0).then_some((i.dwVolumeSerialNumber, index))
    }

    #[allow(dead_code)]
    fn _unused(_: HGLOBAL) {}

    // Second copy of the lockout state under HKCU, so deleting security.json while the app is
    // closed no longer resets the failed-attempt counter.
    const MIRROR_KEY: &str = "Software\\LocalVault\\Lockout";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn mirror_read(name: &str) -> Option<Vec<u8>> {
        use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_BINARY};
        let (k, v) = (wide(MIRROR_KEY), wide(name));
        let mut buf = vec![0u8; 4096];
        let mut len = buf.len() as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                PCWSTR(k.as_ptr()),
                PCWSTR(v.as_ptr()),
                RRF_RT_REG_BINARY,
                None,
                Some(buf.as_mut_ptr() as *mut _),
                Some(&mut len),
            )
        };
        if rc.is_err() {
            return None;
        }
        buf.truncate(len as usize);
        Some(buf)
    }

    pub fn mirror_write(name: &str, data: &[u8]) {
        use windows::Win32::System::Registry::{RegSetKeyValueW, HKEY_CURRENT_USER, REG_BINARY};
        let (k, v) = (wide(MIRROR_KEY), wide(name));
        let _ = unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                PCWSTR(k.as_ptr()),
                PCWSTR(v.as_ptr()),
                REG_BINARY.0,
                Some(data.as_ptr() as *const _),
                data.len() as u32,
            )
        };
    }

    #[allow(dead_code)]
    pub fn mirror_delete(name: &str) {
        use windows::Win32::System::Registry::{RegDeleteKeyValueW, HKEY_CURRENT_USER};
        let (k, v) = (wide(MIRROR_KEY), wide(name));
        let _ = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, PCWSTR(k.as_ptr()), PCWSTR(v.as_ptr())) };
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn hello_available() -> bool { false }
    pub fn hello_verify(_: isize, _: &str) -> Result<bool, String> { Err("Windows Hello is only available on Windows".into()) }
    pub fn copy_secret(_: &str) -> Result<u32, String> { Err("Clipboard not supported on this platform".into()) }
    pub fn clear_if_unchanged(_: u32) -> bool { true }
    pub fn file_id(_: &std::path::Path) -> Option<(u32, u64)> { None }
    pub fn clear_clipboard_now() {}
    pub fn set_capture_protection(_: isize, _: bool) -> bool { false }
    pub fn workstation_locked() -> bool { false }
    pub fn mirror_read(_: &str) -> Option<Vec<u8>> { None }
    pub fn mirror_write(_: &str, _: &[u8]) {}
    #[allow(dead_code)]
    pub fn mirror_delete(_: &str) {}
}

pub use imp::*;
