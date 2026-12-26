//! Native Windows DPAPI wrapper for protecting KeyDeck's master key at rest
//! using the current Windows user's credentials (CurrentUser scope).
//! Zero external crate dependencies.

#[cfg(target_os = "windows")]
mod imp {
    use anyhow::{anyhow, Result};
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut input = DataBlob {
            cb_data: u32::try_from(plaintext.len()).map_err(|_| anyhow!("data too large for DPAPI"))?,
            pb_data: plaintext.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        // UTF-16 description: "KeyDeck Master Key\0"
        let descr: Vec<u16> = "KeyDeck Master Key\0".encode_utf16().collect();

        let ok = unsafe {
            CryptProtectData(
                &mut input,
                descr.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 || output.pb_data.is_null() {
            return Err(anyhow!("Windows DPAPI CryptProtectData failed"));
        }

        let protected = unsafe { std::slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec() };
        unsafe {
            LocalFree(output.pb_data as *mut c_void);
        }
        Ok(protected)
    }

    pub fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut input = DataBlob {
            cb_data: u32::try_from(ciphertext.len()).map_err(|_| anyhow!("DPAPI blob too large"))?,
            pb_data: ciphertext.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        let ok = unsafe {
            CryptUnprotectData(
                &mut input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 || output.pb_data.is_null() {
            return Err(anyhow!("Windows DPAPI CryptUnprotectData failed (wrong user or corrupted blob)"));
        }

        let plaintext = unsafe { std::slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec() };
        unsafe {
            // Zero out sensitive buffer before freeing
            ptr::write_bytes(output.pb_data, 0, output.cb_data as usize);
            LocalFree(output.pb_data as *mut c_void);
        }
        Ok(plaintext)
    }
}

#[cfg(target_os = "windows")]
pub use imp::{protect, unprotect};

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_32_byte_key() {
        let original = [0x42u8; 32];
        let protected = protect(&original).expect("protect failed");
        assert_ne!(protected.as_slice(), &original);
        let recovered = unprotect(&protected).expect("unprotect failed");
        assert_eq!(recovered.as_slice(), &original);
    }
}
