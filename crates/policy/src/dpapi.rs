use anyhow::Result;

#[cfg(windows)]
pub fn dpapi_protect(plaintext: &[u8], entropy: Option<&[u8]>) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CryptProtectData,
    };

    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len())?,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let entropy_blob = entropy.map(|e| CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(e.len()).unwrap_or(0),
        pbData: e.as_ptr() as *mut u8,
    });
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &mut in_blob,
            std::ptr::null(),
            entropy_blob
                .as_ref()
                .map_or(std::ptr::null(), |b| b as *const _),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(anyhow::anyhow!(
            "CryptProtectData failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let slice = unsafe {
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize)
    };
    let out = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(out)
}

#[cfg(windows)]
pub fn dpapi_unprotect(ciphertext: &[u8], entropy: Option<&[u8]>) -> Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CryptUnprotectData,
    };

    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len())?,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let entropy_blob = entropy.map(|e| CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(e.len()).unwrap_or(0),
        pbData: e.as_ptr() as *mut u8,
    });
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &mut in_blob,
            std::ptr::null_mut(),
            entropy_blob
                .as_ref()
                .map_or(std::ptr::null(), |b| b as *const _),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(anyhow::anyhow!(
            "CryptUnprotectData failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let slice = unsafe {
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize)
    };
    let out = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(out)
}

#[cfg(not(windows))]
pub fn dpapi_protect(plaintext: &[u8], _entropy: Option<&[u8]>) -> Result<Vec<u8>> {
    Ok(plaintext.to_vec())
}

#[cfg(not(windows))]
pub fn dpapi_unprotect(ciphertext: &[u8], _entropy: Option<&[u8]>) -> Result<Vec<u8>> {
    Ok(ciphertext.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip() {
        let secret = b"nexii-tls-private-key-material";
        let entropy = b"nexii-v2";
        let sealed = dpapi_protect(secret, Some(entropy)).unwrap();
        assert_ne!(sealed.as_slice(), secret);
        let opened = dpapi_unprotect(&sealed, Some(entropy)).unwrap();
        assert_eq!(opened, secret);
    }
}
