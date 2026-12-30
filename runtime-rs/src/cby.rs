//! Decrypt a `.cby` (IR backend) to its IR text, matching the Python packager
//! in `src/ashlock/package.py`. Uses vetted RustCrypto crates for AES-256-GCM
//! and scrypt. Supports embedded (non-integrity-bound) and external key
//! providers (env / file / command). Remote keys, node-lock, and Python
//! guard-hash integrity binding are not yet implemented natively.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use scrypt::{scrypt, Params};
use sha2::{Digest, Sha256};

use crate::json::{self, Json};

const SEED_CONST: &[u8] = b"ASHLOCK-SEED-OBFUSCATION-v1";

// --- locked, self-zeroizing memory for key material ----------------------
use core::ffi::c_void;

#[cfg(windows)]
fn lock_mem(p: *const u8, len: usize) {
    extern "system" {
        fn VirtualLock(addr: *const c_void, size: usize) -> i32;
    }
    unsafe {
        let _ = VirtualLock(p as *const c_void, len);
    }
}
#[cfg(windows)]
fn unlock_mem(p: *const u8, len: usize) {
    extern "system" {
        fn VirtualUnlock(addr: *const c_void, size: usize) -> i32;
    }
    unsafe {
        let _ = VirtualUnlock(p as *const c_void, len);
    }
}
#[cfg(unix)]
fn lock_mem(p: *const u8, len: usize) {
    extern "C" {
        fn mlock(addr: *const c_void, len: usize) -> i32;
    }
    unsafe {
        let _ = mlock(p as *const c_void, len);
    }
}
#[cfg(unix)]
fn unlock_mem(p: *const u8, len: usize) {
    extern "C" {
        fn munlock(addr: *const c_void, len: usize) -> i32;
    }
    unsafe {
        let _ = munlock(p as *const c_void, len);
    }
}
#[cfg(not(any(windows, unix)))]
fn lock_mem(_: *const u8, _: usize) {}
#[cfg(not(any(windows, unix)))]
fn unlock_mem(_: *const u8, _: usize) {}

/// A heap buffer locked into RAM (kept out of swap) on creation and
/// volatile-zeroized + unlocked on drop. Holds the AES key during decrypt.
pub struct SecureBuf {
    buf: Vec<u8>,
}
impl SecureBuf {
    pub fn new(data: Vec<u8>) -> SecureBuf {
        let b = SecureBuf { buf: data };
        if !b.buf.is_empty() {
            lock_mem(b.buf.as_ptr(), b.buf.len());
        }
        b
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}
impl Drop for SecureBuf {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        for i in 0..self.buf.len() {
            unsafe {
                core::ptr::write_volatile(self.buf.as_mut_ptr().add(i), 0u8);
            }
        }
        unlock_mem(self.buf.as_ptr(), self.buf.len());
    }
}

/// A decrypted IR artifact plus the policy the runtime must enforce.
pub struct Loaded {
    pub ir_text: String,
    pub triggers: Vec<String>,
    pub on_break: Vec<String>,
    pub ephemeral: bool,
    pub one_time: bool,
}

fn str_list(j: Option<&Json>) -> Vec<String> {
    match j {
        Some(Json::Arr(items)) => items.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        _ => Vec::new(),
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn b64decode(s: &str) -> Result<Vec<u8>, String> {
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        table[*c as usize] = i as u8;
    }
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &c in s.trim().as_bytes() {
        if c == b'=' {
            break;
        }
        let v = table[c as usize];
        if v == 255 {
            return Err("invalid base64".into());
        }
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Ok(out)
}

fn deobfuscate(seed_field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(seed_field.len());
    let mut block = [0u8; 32];
    let mut counter: u32 = 0;
    let mut have = 0usize;
    for (i, b) in seed_field.iter().enumerate() {
        if i == have {
            let mut h = Sha256::new();
            h.update(SEED_CONST);
            h.update(counter.to_be_bytes());
            block = h.finalize().into();
            counter += 1;
            have += 32;
        }
        out.push(b ^ block[i % 32]);
    }
    out
}

fn coerce_key(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() == 32 {
        return Ok(data.to_vec());
    }
    let text = String::from_utf8_lossy(data);
    let t = text.trim();
    if t.len() == 64 {
        if let Ok(bytes) = (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(&t[i..i + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
        {
            return Ok(bytes);
        }
    }
    let dec = b64decode(t)?;
    if dec.len() == 32 {
        return Ok(dec);
    }
    Err("key material must be 32 bytes (raw, 64-char hex, or base64)".into())
}

fn resolve_provider(provider: &str, key: &Json) -> Result<Vec<u8>, String> {
    let locator = key.get("locator").and_then(|j| j.as_str()).unwrap_or("");
    match provider {
        "env" => std::env::var(locator)
            .map(|v| v.into_bytes())
            .map_err(|_| format!("environment variable {:?} is not set", locator)),
        "file" => std::fs::read(locator).map_err(|e| format!("cannot read key file {:?}: {}", locator, e)),
        "command" => {
            let output = if cfg!(windows) {
                std::process::Command::new("cmd").args(["/C", locator]).output()
            } else {
                std::process::Command::new("sh").args(["-c", locator]).output()
            }
            .map_err(|e| format!("key command failed to start: {}", e))?;
            if !output.status.success() {
                return Err("key command exited non-zero".into());
            }
            Ok(output.stdout)
        }
        "remote" => fetch_remote(key),
        other => Err(format!("key provider {:?} not supported natively", other)),
    }
}

#[cfg(feature = "remote")]
fn fetch_remote(key: &Json) -> Result<Vec<u8>, String> {
    let url = key.get("locator").and_then(|j| j.as_str()).unwrap_or("");
    if url.is_empty() {
        return Err("remote provider requires a 'locator' URL".into());
    }
    let insecure = key.get("allow_insecure").and_then(|j| j.as_bool()).unwrap_or(false);
    if !url.to_lowercase().starts_with("https://") && !insecure {
        return Err("remote key URL must be https (set allow_insecure to override)".into());
    }
    let mut req = ureq::get(url);
    if let Some(env) = key.get("auth_env").and_then(|j| j.as_str()) {
        let tok = std::env::var(env).map_err(|_| format!("auth env var {:?} is not set", env))?;
        req = req.set("Authorization", &format!("Bearer {}", tok));
    }
    let body = req
        .call()
        .map_err(|e| format!("remote key fetch failed: {}", e))?
        .into_string()
        .map_err(|e| format!("remote key read failed: {}", e))?;
    let text = body.trim();
    if let Ok(j) = json::parse(text) {
        if let Some(k) = j.get("key").and_then(|v| v.as_str()) {
            return Ok(k.as_bytes().to_vec());
        }
    }
    Ok(text.as_bytes().to_vec())
}

#[cfg(not(feature = "remote"))]
fn fetch_remote(_key: &Json) -> Result<Vec<u8>, String> {
    Err("remote key provider not compiled in (build with --features remote)".into())
}

/// Decrypt an IR-backend `.cby` (as text) to its IR text + enforced policy.
pub fn decrypt(pkg_text: &str, config_bytes: Option<&[u8]>) -> Result<Loaded, String> {
    let pkg = json::parse(pkg_text).map_err(|e| format!("package header unreadable: {}", e))?;

    if pkg.get("magic").and_then(|j| j.as_str()) != Some("CBY1") {
        return Err("not a Ashlock package".into());
    }
    let backend = pkg.get("backend").and_then(|j| j.as_str()).unwrap_or("stack");
    if backend != "ir" {
        return Err(format!(
            "artifact backend is {:?}; the native runtime only runs IR artifacts (ashlock build-ir)",
            backend
        ));
    }
    let policy = pkg.get("policy").ok_or("missing policy")?;
    let key = pkg.get("key").ok_or("missing key field")?;
    let provider = key.get("provider").and_then(|j| j.as_str()).unwrap_or("embedded");
    let salt_b64 = pkg.get("salt").and_then(|j| j.as_str()).ok_or("missing salt")?;
    let seed_b64 = pkg.get("seed").and_then(|j| j.as_str()).ok_or("missing seed")?;
    let payload_b64 = pkg.get("payload").and_then(|j| j.as_str()).ok_or("missing payload")?;

    let bound = pkg
        .get("config")
        .and_then(|c| c.get("bound"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    let config_digest = if bound {
        let cb = config_bytes.ok_or("artifact is config-bound; supply --config <file>")?;
        hex(&sha256(cb))
    } else {
        String::new()
    };

    // Derive / fetch the key.
    let aes_key: Vec<u8> = match provider {
        "embedded" => {
            let integrity = policy.get("integrity_bound").and_then(|b| b.as_bool()).unwrap_or(false);
            let node_lock = policy.get("node_lock").and_then(|b| b.as_bool()).unwrap_or(false);
            if integrity || node_lock {
                return Err("native runtime cannot derive integrity/node-bound embedded keys; \
                            rebuild with --no-integrity or use external keys"
                    .into());
            }
            let seed_field = b64decode(seed_b64)?;
            if seed_field.is_empty() {
                return Err("embedded artifact missing seed".into());
            }
            let seed = deobfuscate(&seed_field);
            let salt = b64decode(salt_b64)?;
            let params = Params::new(15, 8, 1, 32).map_err(|e| e.to_string())?;
            let mut out = [0u8; 32];
            scrypt(&seed, &salt, &params, &mut out).map_err(|e| e.to_string())?;
            out.to_vec()
        }
        "external" => return Err("artifact uses a caller-supplied key; not available natively".into()),
        other => coerce_key(&resolve_provider(other, key)?)?,
    };

    // Reconstruct the exact AAD the Python packager authenticated.
    let aad_obj = Json::Obj(vec![
        ("magic".into(), pkg.get("magic").cloned().unwrap()),
        ("policy".into(), policy.clone()),
        ("salt".into(), Json::Str(salt_b64.to_string())),
        ("seed".into(), Json::Str(seed_b64.to_string())),
        ("key".into(), key.clone()),
        ("config_digest".into(), Json::Str(config_digest)),
        ("backend".into(), Json::Str(backend.to_string())),
    ]);
    let aad = json::dump_sorted_compact(&aad_obj).into_bytes();

    let blob = b64decode(payload_b64)?;
    if blob.len() < 12 {
        return Err("ciphertext too short".into());
    }
    let (nonce, ct) = blob.split_at(12);

    // Hold the key in locked, self-zeroizing memory for its short lifetime.
    let key_buf = SecureBuf::new(aes_key);
    let cipher = Aes256Gcm::new_from_slice(key_buf.as_slice()).map_err(|_| "bad key length")?;
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
        .map_err(|_| {
            "integrity/key verification failed - refusing to run (guard tampered, \
             wrong key, or corrupted artifact)"
                .to_string()
        });
    drop(key_buf); // zeroize + unlock immediately after use

    let pt = pt?;
    let ir_text = String::from_utf8(pt).map_err(|_| "decrypted payload is not valid IR text")?;
    Ok(Loaded {
        ir_text,
        triggers: str_list(policy.get("triggers")),
        on_break: str_list(policy.get("on_break")),
        ephemeral: policy.get("ephemeral").and_then(|b| b.as_bool()).unwrap_or(true),
        one_time: policy.get("one_time").and_then(|b| b.as_bool()).unwrap_or(false),
    })
}
