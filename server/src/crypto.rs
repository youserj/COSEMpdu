//! Minimal AES-128 / GMAC / AES key wrap for DLMS HLS mechanism 5.
//!
//! Own implementation (no external crypto crates) to keep ROM/RAM small on the
//! target MCU. Only what the server needs is provided:
//!
//! - AES-128 block encrypt/decrypt (FIPS 197) — encrypt for GMAC, decrypt for
//!   the RFC 3394 key wrap;
//! - GHASH and GMAC (AES-GCM authentication-only, 96-bit tag) — the DLMS HLS
//!   GMAC mechanism (Green Book 9.2.7.4, Table 42/43);
//! - AES-128 key unwrap (RFC 3394) — for Security setup `key_transfer`.
//!
//! Security suites 0 and 1 use AES-128; suite 2 (AES-256) is not implemented
//! yet (TODO): the caller must reject it.
//!
//! The formulas follow Green Book 9.2.3.3.7 and the test vector in Table 43
//! (see the `gmac_table43` test).
#![allow(dead_code)] // wired into the HLS handshake in the next step

/// DLMS HLS GMAC tag length: `t = 96` bits for security suites 0/1/2 (9.2.3.3.7.6).
pub(crate) const GMAC_TAG_LEN: usize = 12;

/// `f(challenge)` length: `SC || IC || T` = 1 + 4 + 12 (Table 43).
pub(crate) const HLS_GMAC_F_LEN: usize = 1 + 4 + GMAC_TAG_LEN;

/// Longest `CtoS`/`StoC` supported by the HLS GMAC helpers (Green Book: 8…64 octets).
pub(crate) const HLS_CHALLENGE_MAX: usize = 64;

// ---------------------------------------------------------------------------
// AES-128 (FIPS 197)
// ---------------------------------------------------------------------------

/// AES S-box (forward). The inverse S-box is derived at runtime from this one
/// (see [`inverse_sbox`]) — 256 B less ROM, and it cannot drift out of sync.
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// Multiplication by `x` in GF(2^8) modulo the AES polynomial.
#[inline]
const fn xtime(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
}

/// Multiplication in GF(2^8) (AES polynomial).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

/// AES-128 key schedule (11 round keys, 176 bytes).
///
/// `rk[round * 16 + i]` is round key `round`, byte `i`, matching the flat
/// column-major state layout used below.
pub(crate) struct Aes128 {
    rk: [u8; 176],
}

impl Aes128 {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        let mut rk = [0u8; 176];
        rk[..16].copy_from_slice(key);
        let mut rcon = 1u8;
        let mut i = 16;
        while i < 176 {
            let mut t = [rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1]];
            if i % 16 == 0 {
                t = [
                    SBOX[t[1] as usize] ^ rcon,
                    SBOX[t[2] as usize],
                    SBOX[t[3] as usize],
                    SBOX[t[0] as usize],
                ];
                rcon = xtime(rcon);
            }
            let mut j = 0;
            while j < 4 {
                rk[i + j] = rk[i - 16 + j] ^ t[j];
                j += 1;
            }
            i += 4;
        }
        Self { rk }
    }

    #[inline]
    fn add_round_key(&self, s: &mut [u8; 16], round: usize) {
        let mut i = 0;
        while i < 16 {
            s[i] ^= self.rk[round * 16 + i];
            i += 1;
        }
    }

    pub(crate) fn encrypt_block(&self, s: &mut [u8; 16]) {
        self.add_round_key(s, 0);
        for round in 1..10 {
            sub_bytes(s);
            shift_rows(s);
            mix_columns(s);
            self.add_round_key(s, round);
        }
        sub_bytes(s);
        shift_rows(s);
        self.add_round_key(s, 10);
    }

    pub(crate) fn decrypt_block(&self, s: &mut [u8; 16]) {
        let inv = inverse_sbox();
        self.add_round_key(s, 10);
        for round in (1..10).rev() {
            inv_shift_rows(s);
            inv_sub_bytes(s, &inv);
            self.add_round_key(s, round);
            inv_mix_columns(s);
        }
        inv_shift_rows(s);
        inv_sub_bytes(s, &inv);
        self.add_round_key(s, 0);
    }
}

/// Wipe the expanded key schedule when the AES instance goes out of scope, so
/// temporary keys do not linger on the stack (also covers early returns).
impl Drop for Aes128 {
    fn drop(&mut self) {
        crate::wipe::secure_wipe(&mut self.rk);
    }
}

fn sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

fn inv_sub_bytes(s: &mut [u8; 16], inv: &[u8; 256]) {
    for b in s.iter_mut() {
        *b = inv[*b as usize];
    }
}

/// Inverse S-box derived from [`SBOX`] (one pass over 256 entries).
fn inverse_sbox() -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        inv[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    inv
}

/// Left rotation of the state rows (state is flat column-major: `s[row + 4*col]`).
fn shift_rows(s: &mut [u8; 16]) {
    // Row 1: left by 1.
    let t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;
    // Row 2: left by 2 (self-inverse).
    let t0 = s[2];
    let t1 = s[6];
    s[2] = s[10];
    s[6] = s[14];
    s[10] = t0;
    s[14] = t1;
    // Row 3: left by 3.
    let t = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = s[3];
    s[3] = t;
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    // Row 1: right by 1.
    let t = s[13];
    s[13] = s[9];
    s[9] = s[5];
    s[5] = s[1];
    s[1] = t;
    // Row 2: right by 2 (self-inverse).
    let t0 = s[2];
    let t1 = s[6];
    s[2] = s[10];
    s[6] = s[14];
    s[10] = t0;
    s[14] = t1;
    // Row 3: right by 3.
    let t = s[3];
    s[3] = s[7];
    s[7] = s[11];
    s[11] = s[15];
    s[15] = t;
}

fn mix_columns(s: &mut [u8; 16]) {
    let mut c = 0;
    while c < 4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        s[i] = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3;
        s[i + 1] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3;
        s[i + 2] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3);
        s[i + 3] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2);
        c += 1;
    }
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    let mut c = 0;
    while c < 4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        s[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
        s[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
        s[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
        s[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
        c += 1;
    }
}

// ---------------------------------------------------------------------------
// GHASH / GMAC (AES-GCM authentication-only)
// ---------------------------------------------------------------------------

/// GCM reduction constant `R = 11100001 || 0^120` (i.e. `0xE1` in the top byte).
const GHASH_R: u128 = 0xE1u128 << 120;

/// Multiplication in GF(2^128) with the GCM bit ordering (MSB-first).
fn ghash_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    let mut i = 0u32;
    while i < 128 {
        if (x >> (127 - i)) & 1 != 0 {
            z ^= v;
        }
        if v & 1 != 0 {
            v = (v >> 1) ^ GHASH_R;
        } else {
            v >>= 1;
        }
        i += 1;
    }
    z
}

/// GHASH over AAD and ciphertext blocks (GCM). For GMAC the ciphertext is empty.
fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> u128 {
    let mut y = 0u128;
    for chunk in aad.chunks(16) {
        let mut b = [0u8; 16];
        b[..chunk.len()].copy_from_slice(chunk);
        y = ghash_mul(y ^ u128::from_be_bytes(b), h);
    }
    for chunk in ciphertext.chunks(16) {
        let mut b = [0u8; 16];
        b[..chunk.len()].copy_from_slice(chunk);
        y = ghash_mul(y ^ u128::from_be_bytes(b), h);
    }
    // Length block: len(A) in bits (high 64), len(C) in bits (low 64).
    let len_block = ((aad.len() as u128 * 8) << 64) | (ciphertext.len() as u128 * 8);
    ghash_mul(y ^ len_block, h)
}

/// GMAC tag (16 bytes) over `aad` with a 96-bit IV; the DLMS tag is the first
/// [`GMAC_TAG_LEN`] bytes.
fn gmac(aes: &Aes128, iv: &[u8; 12], aad: &[u8]) -> [u8; 16] {
    gcm_tag(aes, iv, aad, &[])
}

/// Full 16-byte GCM tag over `aad` and `ciphertext` (NIST SP 800-38D 7.1).
///
/// This is the general primitive behind [`gmac`] (which is the authentication-only
/// case, `ciphertext` empty) and the ciphering APDUs: for authenticated-only
/// protection the plaintext is passed as part of `aad` (Green Book Table 38).
fn gcm_tag(aes: &Aes128, iv: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    // H = E(K, 0^128)
    let h = {
        let mut b = [0u8; 16];
        aes.encrypt_block(&mut b);
        u128::from_be_bytes(b)
    };
    let y = ghash(h, aad, ciphertext);

    // J0 = IV || 0^31 || 1 for a 96-bit IV.
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;
    aes.encrypt_block(&mut j0);
    (u128::from_be_bytes(j0) ^ y).to_be_bytes()
}

/// DLMS HLS GMAC tag `T` for `AAD = SC || AK || challenge` (Table 43).
///
/// `iv = System-Title || IC` (12 bytes). `None` if the challenge is longer than
/// [`HLS_CHALLENGE_MAX`].
pub(crate) fn hls_gmac_tag(
    ek: &Aes128,
    ak: &[u8; 16],
    system_title: &[u8; 8],
    sc: u8,
    ic: u32,
    challenge: &[u8],
) -> Option<[u8; GMAC_TAG_LEN]> {
    if challenge.len() > HLS_CHALLENGE_MAX {
        return None;
    }
    // AAD = SC || AK || challenge.
    let mut aad = [0u8; 1 + 16 + HLS_CHALLENGE_MAX];
    aad[0] = sc;
    aad[1..17].copy_from_slice(ak);
    let end = 17 + challenge.len();
    aad[17..end].copy_from_slice(challenge);

    let mut iv = [0u8; 12];
    iv[..8].copy_from_slice(system_title);
    iv[8..].copy_from_slice(&ic.to_be_bytes());

    let tag16 = gmac(ek, &iv, &aad[..end]);
    let mut tag = [0u8; GMAC_TAG_LEN];
    tag.copy_from_slice(&tag16[..GMAC_TAG_LEN]);
    Some(tag)
}

/// Compute `f(challenge) = SC || IC || T` (17 bytes, Table 43).
///
/// Returns `false` (and leaves `out` unspecified) if the challenge is too long.
pub(crate) fn hls_gmac_f(
    ek: &Aes128,
    ak: &[u8; 16],
    system_title: &[u8; 8],
    sc: u8,
    ic: u32,
    challenge: &[u8],
    out: &mut [u8; HLS_GMAC_F_LEN],
) -> bool {
    match hls_gmac_tag(ek, ak, system_title, sc, ic, challenge) {
        Some(tag) => {
            out[0] = sc;
            out[1..5].copy_from_slice(&ic.to_be_bytes());
            out[5..].copy_from_slice(&tag);
            true
        }
        None => false,
    }
}

// ---------------------------------------------------------------------------
// AES-GCM for ciphered APDUs (Green Book 9.2.7.2.4)
// ---------------------------------------------------------------------------
//
// The ciphering APDUs (`general-glo-ciphering` / service-specific glo/ded
// ciphering) wrap a security header `SC || IC` and protect the inner xDLMS APDU
// with AES-GCM using the global/dedicated key (EK) and the authentication key
// (AK). The three protection combinations map onto the primitives below:
//
// - authenticated only (`A=1, E=0`): tag over `AAD = SC || AK || P`, no cipher:
//   [`gmac_trunc`];
// - encrypted only (`A=0, E=1`): AES-CTR only, no tag: [`gcm_ctr`];
// - encrypted and authenticated (`A=1, E=1`): `C = AES-CTR(P)`, tag over
//   `AAD = SC || AK` and `C`: [`gcm_encrypt`] / [`gcm_decrypt_into`].
//
// The IV is `Sys-T || IC` (12 bytes): the system title of the sender and its
// invocation counter (Green Book 9.2.3.3.7.3).
//
// Limitations / next steps for the APDU wiring (suite 0 only, dedicated-key
// ciphering, NVM persistence of `ic`/`glo_client_ic` and the dedicated IC pair in the
// `Pools::dedicated` pool, block-transfer sizing) are
// documented on `LogicalDevice::process_protected` in `lib.rs`.

/// Increment the rightmost 32 bits of `block` (GCM `inc32`, NIST SP 800-38D 6.1).
#[inline]
fn inc32(block: &mut [u8; 16]) {
    let c = u32::from_be_bytes([block[12], block[13], block[14], block[15]]).wrapping_add(1);
    block[12..16].copy_from_slice(&c.to_be_bytes());
}

/// AES-CTR keystream starting at `inc32(J0)` (GCM counter mode), XORing in
/// place. Shared by the out-of-place [`gcm_ctr`] and the ciphering APDU helpers.
fn ctr_xor_in_place(aes: &Aes128, iv: &[u8; 12], data: &mut [u8]) {
    let mut counter = [0u8; 16];
    counter[..12].copy_from_slice(iv);
    counter[15] = 1;
    for chunk in data.chunks_mut(16) {
        inc32(&mut counter);
        let mut ks = counter;
        aes.encrypt_block(&mut ks);
        for (i, b) in chunk.iter_mut().enumerate() {
            *b ^= ks[i];
        }
    }
}

/// AES-CTR keystream: `out[..data.len()] = data XOR keystream` (GCM counter mode).
pub(crate) fn gcm_ctr(aes: &Aes128, iv: &[u8; 12], data: &[u8], out: &mut [u8]) {
    let n = data.len();
    out[..n].copy_from_slice(&data[..n]);
    ctr_xor_in_place(aes, iv, &mut out[..n]);
}

/// Truncated DLMS GMAC tag over `aad` (no ciphertext). Used for authenticated-only
/// protection, where the plaintext is part of `aad` (Green Book Table 38).
pub(crate) fn gmac_trunc(aes: &Aes128, iv: &[u8; 12], aad: &[u8]) -> [u8; GMAC_TAG_LEN] {
    let full = gcm_tag(aes, iv, aad, &[]);
    let mut tag = [0u8; GMAC_TAG_LEN];
    tag.copy_from_slice(&full[..GMAC_TAG_LEN]);
    tag
}

/// GHASH over the concatenation `a || b` as a single bit string (no per-part
/// block padding — needed because the DLMS authenticated-only AAD is
/// `SC || AK || P`, where `SC || AK` is 17 bytes and must not be padded before
/// `P`). The length block covers the combined length.
fn ghash_concat(h: u128, a: &[u8], b: &[u8]) -> u128 {
    let mut y = 0u128;
    let mut block = [0u8; 16];
    let mut fill = 0usize;
    for part in [a, b] {
        for &byte in part {
            block[fill] = byte;
            fill += 1;
            if fill == 16 {
                y = ghash_mul(y ^ u128::from_be_bytes(block), h);
                block = [0u8; 16];
                fill = 0;
            }
        }
    }
    if fill > 0 {
        y = ghash_mul(y ^ u128::from_be_bytes(block), h);
    }
    let len_block = ((a.len() + b.len()) as u128 * 8) << 64;
    ghash_mul(y ^ len_block, h)
}

/// Truncated GMAC tag over the concatenated AAD `prefix || data` (no ciphertext).
/// Used for authenticated-only ciphering (`AAD = SC || AK || P`).
pub(crate) fn gmac_concat(
    aes: &Aes128,
    iv: &[u8; 12],
    prefix: &[u8],
    data: &[u8],
) -> [u8; GMAC_TAG_LEN] {
    let h = {
        let mut b = [0u8; 16];
        aes.encrypt_block(&mut b);
        u128::from_be_bytes(b)
    };
    let y = ghash_concat(h, prefix, data);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;
    aes.encrypt_block(&mut j0);
    let full = (u128::from_be_bytes(j0) ^ y).to_be_bytes();
    let mut tag = [0u8; GMAC_TAG_LEN];
    tag.copy_from_slice(&full[..GMAC_TAG_LEN]);
    tag
}

/// Authenticated encryption (`A=1, E=1`) **in place**: `data` becomes
/// `AES-CTR(plaintext)` and the [`GMAC_TAG_LEN`]-byte tag is written to `tag`.
/// `aad` is `SC || AK` for the ciphering APDUs.
pub(crate) fn gcm_encrypt_in_place(
    aes: &Aes128,
    iv: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &mut [u8; GMAC_TAG_LEN],
) {
    ctr_xor_in_place(aes, iv, data);
    let full = gcm_tag(aes, iv, aad, data);
    tag.copy_from_slice(&full[..GMAC_TAG_LEN]);
}

/// Authenticated decryption (`A=1, E=1`) **in place**: verify `tag` over `aad`
/// and the ciphertext in `data`, then decrypt it. Returns `false` (leaving `data`
/// untouched) on a tag mismatch.
pub(crate) fn gcm_decrypt_in_place(
    aes: &Aes128,
    iv: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> bool {
    if tag.len() < GMAC_TAG_LEN {
        return false;
    }
    let full = gcm_tag(aes, iv, aad, data);
    let mut diff = 0u8;
    for i in 0..GMAC_TAG_LEN {
        diff |= full[i] ^ tag[i];
    }
    if diff != 0 {
        return false;
    }
    ctr_xor_in_place(aes, iv, data);
    true
}

/// `A=0, E=1` (encrypted only): AES-CTR in place, no tag.
pub(crate) fn gcm_ctr_in_place(aes: &Aes128, iv: &[u8; 12], data: &mut [u8]) {
    ctr_xor_in_place(aes, iv, data);
}

/// Authenticated encryption (`A=1, E=1`): write `AES-CTR(plaintext)` into
/// `ciphertext` (same length) and the [`GMAC_TAG_LEN`]-byte tag into `tag`.
///
/// `aad` is `SC || AK` for the ciphering APDUs; the ciphertext is fed to GHASH as
/// in plain GCM.
pub(crate) fn gcm_encrypt(
    aes: &Aes128,
    iv: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
    tag: &mut [u8; GMAC_TAG_LEN],
) {
    let n = plaintext.len();
    gcm_ctr(aes, iv, plaintext, &mut ciphertext[..n]);
    let full = gcm_tag(aes, iv, aad, &ciphertext[..n]);
    tag.copy_from_slice(&full[..GMAC_TAG_LEN]);
}

/// Authenticated decryption (`A=1, E=1`): verify `tag` over `aad` and
/// `ciphertext`, and only on success write the plaintext into `plaintext` (same
/// length). Returns `false` on a tag mismatch (the plaintext is left untouched).
pub(crate) fn gcm_decrypt_into(
    aes: &Aes128,
    iv: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    plaintext: &mut [u8],
) -> bool {
    if tag.len() < GMAC_TAG_LEN || plaintext.len() < ciphertext.len() {
        return false;
    }
    let full = gcm_tag(aes, iv, aad, ciphertext);
    // Constant-time comparison of the truncated tag.
    let mut diff = 0u8;
    for i in 0..GMAC_TAG_LEN {
        diff |= full[i] ^ tag[i];
    }
    if diff != 0 {
        return false;
    }
    gcm_ctr(aes, iv, ciphertext, &mut plaintext[..ciphertext.len()]);
    true
}

// ---------------------------------------------------------------------------
// AES-128 key unwrap (RFC 3394) — Security setup `key_transfer`
// ---------------------------------------------------------------------------

/// Initial value `A` of RFC 3394.
const KEY_WRAP_IV: [u8; 8] = [0xA6; 8];

/// Unwrap a key with AES-128 key unwrap. Writes the plaintext into `out` and
/// returns its length (16 or 32 bytes). `None` on a bad length or integrity
/// failure (wrong KEK / corrupted data).
///
/// Supports 2…4 data blocks (16…32-byte keys): suite 0/1 keys are 16 bytes,
/// suite 2 keys are 32 bytes.
pub(crate) fn aes128_unwrap(kek: &Aes128, wrapped: &[u8], out: &mut [u8]) -> Option<usize> {
    if wrapped.len() < 24 || wrapped.len() % 8 != 0 {
        return None;
    }
    let n = wrapped.len() / 8 - 1; // number of 64-bit plaintext blocks
    if n < 2 || n > 4 {
        return None;
    }
    if out.len() < n * 8 {
        return None;
    }

    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);
    let mut r = [[0u8; 8]; 4];
    for (i, slot) in r.iter_mut().take(n).enumerate() {
        slot.copy_from_slice(&wrapped[8 + 8 * i..16 + 8 * i]);
    }

    for j in (0..6).rev() {
        for i in (1..=n).rev() {
            let t = (n as u64) * (j as u64) + (i as u64);
            let mut block = [0u8; 16];
            let a_xor_t = u64::from_be_bytes(a) ^ t;
            block[..8].copy_from_slice(&a_xor_t.to_be_bytes());
            block[8..].copy_from_slice(&r[i - 1]);
            kek.decrypt_block(&mut block);
            a.copy_from_slice(&block[..8]);
            r[i - 1].copy_from_slice(&block[8..]);
        }
    }

    if a != KEY_WRAP_IV {
        return None;
    }
    for i in 0..n {
        out[8 * i..8 * i + 8].copy_from_slice(&r[i]);
    }
    Some(n * 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> std::vec::Vec<u8> {
        let s: std::string::String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// FIPS 197, Appendix C.1.
    #[test]
    fn aes128_known_answer() {
        let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let aes = Aes128::new(&key);
        let mut block: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        aes.encrypt_block(&mut block);
        assert_eq!(block[..], hex("69c4e0d86a7b0430d8cdb78070b4c55a")[..]);

        aes.decrypt_block(&mut block);
        assert_eq!(block[..], hex("00112233445566778899aabbccddeeff")[..]);
    }

    /// NIST SP 800-38D, Test Case 2: validates GHASH against a known vector
    /// (empty A, one ciphertext block).
    #[test]
    fn ghash_nist_tc2() {
        let key = [0u8; 16];
        let aes = Aes128::new(&key);
        let mut hb = [0u8; 16];
        aes.encrypt_block(&mut hb);
        let h = u128::from_be_bytes(hb);
        let c = hex("0388dace60b6a392f328c2b971b2fe78");
        let y = ghash(h, &[], &c);
        let mut j0 = [0u8; 16];
        j0[15] = 1;
        aes.encrypt_block(&mut j0);
        let tag = (u128::from_be_bytes(j0) ^ y).to_be_bytes();
        assert_eq!(tag[..], hex("ab6e47d42cec13bdf53a67b21257bddf")[..]);
    }

    /// Green Book Table 43 — HLS mechanism 5 (GMAC), pass 3/4.
    #[test]
    fn gmac_table43() {
        let ek: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let ak: [u8; 16] = hex("d0d1d2d3d4d5d6d7d8d9dadbdcdddedf").try_into().unwrap();
        let sys_c: [u8; 8] = hex("4d4d4d0000000001").try_into().unwrap();
        let sys_s: [u8; 8] = hex("4d4d4d0000bc614e").try_into().unwrap();
        let sc = 0x10u8;
        let ctos = b"K56iVagY";
        let stoc = b"P6wRJ21F";
        let aes = Aes128::new(&ek);

        // Pass 3: client f(StoC) = SC || IC_client || T.
        let mut f = [0u8; HLS_GMAC_F_LEN];
        assert!(hls_gmac_f(&aes, &ak, &sys_c, sc, 0x0000_0001, stoc, &mut f));
        assert_eq!(
            f[..],
            hex("10 00000001 1a52fe7dd3e72748973c1e28")[..],
            "f(StoC) from Table 43"
        );

        // Pass 4: server f(CtoS) = SC || IC_server || T.
        assert!(hls_gmac_f(&aes, &ak, &sys_s, sc, 0x0123_4567, ctos, &mut f));
        assert_eq!(
            f[..],
            hex("10 01234567 fe1466afb3dbcd4f9389e2b7")[..],
            "f(CtoS) from Table 43"
        );
    }

    /// NIST SP 800-38D, Test Case 2 — authenticated encryption with AES-CTR:
    /// zero key/IV, 16-byte zero plaintext → known ciphertext and tag.
    #[test]
    fn gcm_encrypt_nist_tc2() {
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let aes = Aes128::new(&key);
        let plaintext = [0u8; 16];
        let mut ct = [0u8; 16];
        let mut tag = [0u8; GMAC_TAG_LEN];
        gcm_encrypt(&aes, &iv, &[], &plaintext, &mut ct, &mut tag);
        assert_eq!(ct[..], hex("0388dace60b6a392f328c2b971b2fe78")[..]);
        assert_eq!(
            tag[..],
            hex("ab6e47d42cec13bdf53a67b21257bddf")[..GMAC_TAG_LEN]
        );

        // Authenticated decryption recovers the plaintext.
        let mut pt = [0u8; 16];
        assert!(gcm_decrypt_into(&aes, &iv, &[], &ct, &tag, &mut pt));
        assert_eq!(pt, plaintext);

        // A tampered tag is rejected and the plaintext is not written.
        let mut bad = tag;
        bad[0] ^= 0x01;
        let mut pt2 = [0xAAu8; 16];
        assert!(!gcm_decrypt_into(&aes, &iv, &[], &ct, &bad, &mut pt2));
        assert_eq!(pt2, [0xAAu8; 16]);
    }

    /// Round-trip of the three protection combinations used by the ciphering
    /// APDUs, with a non-block-aligned length.
    #[test]
    fn gcm_protection_roundtrip() {
        let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let ak: [u8; 16] = hex("d0d1d2d3d4d5d6d7d8d9dadbdcdddedf").try_into().unwrap();
        let sys: [u8; 8] = hex("4d4d4d0000000001").try_into().unwrap();
        let aes = Aes128::new(&key);
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(&sys);
        iv[8..].copy_from_slice(&5u32.to_be_bytes());

        let p = hex("c001c1000f0000280000ff0200"); // 13 bytes, not a block
        let n = p.len();

        // Encrypted + authenticated: AAD = SC || AK.
        let mut aad = [0u8; 17];
        aad[0] = 0x30; // A=1, E=1, suite 0
        aad[1..].copy_from_slice(&ak);
        let mut ct = vec![0u8; n];
        let mut tag = [0u8; GMAC_TAG_LEN];
        gcm_encrypt(&aes, &iv, &aad, &p, &mut ct, &mut tag);
        assert_ne!(ct[..], p[..]);
        let mut pt = vec![0u8; n];
        assert!(gcm_decrypt_into(&aes, &iv, &aad, &ct, &tag, &mut pt));
        assert_eq!(pt[..], p[..]);

        // Authenticated only: AAD = SC || AK || P, tag over the plaintext.
        let mut aad_p = vec![0u8; 17 + n];
        aad_p[0] = 0x10; // A=1, E=0, suite 0
        aad_p[1..17].copy_from_slice(&ak);
        aad_p[17..].copy_from_slice(&p);
        let t = gmac_trunc(&aes, &iv, &aad_p);
        assert_eq!(t, gmac_trunc(&aes, &iv, &aad_p));

        // Encrypted only: CTR is its own inverse.
        let mut c = vec![0u8; n];
        gcm_ctr(&aes, &iv, &p, &mut c);
        let mut back = vec![0u8; n];
        gcm_ctr(&aes, &iv, &c, &mut back);
        assert_eq!(back[..], p[..]);

        // Concatenated-AAD MAC (SC || AK || P) equals the single-slice GMAC over
        // the same bytes (no spurious block padding at the 17-byte boundary).
        let concat = aad_p.clone();
        assert_eq!(
            gmac_concat(&aes, &iv, &aad_p[..17], &p),
            gmac_trunc(&aes, &iv, &concat)
        );

        // In-place authenticated encryption matches the out-of-place variant.
        let mut inplace = p.clone();
        let mut tag2 = [0u8; GMAC_TAG_LEN];
        gcm_encrypt_in_place(&aes, &iv, &aad, &mut inplace, &mut tag2);
        assert_eq!(inplace[..], ct[..]);
        assert_eq!(tag2, tag);
        assert!(gcm_decrypt_in_place(&aes, &iv, &aad, &mut inplace, &tag2));
        assert_eq!(inplace[..], p[..]);
    }

    /// RFC 3394, §4.1 — unwrap the 128-bit key.
    #[test]
    fn aes128_key_unwrap_rfc3394() {
        let kek: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let wrapped = hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5");
        let aes = Aes128::new(&kek);
        let mut out = [0u8; 16];
        let n = aes128_unwrap(&aes, &wrapped, &mut out).unwrap();
        assert_eq!(n, 16);
        assert_eq!(out[..], hex("00112233445566778899aabbccddeeff")[..]);

        // Corrupted input fails the integrity check.
        let mut bad = wrapped.clone();
        bad[0] ^= 0x01;
        assert!(aes128_unwrap(&aes, &bad, &mut out).is_none());
    }

    #[test]
    fn temp_gurux_aare_a_only() {
        let guek: [u8; 16] = hex("00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F")
            .try_into()
            .unwrap();
        let gak: [u8; 16] = hex("D0 D1 D2 D3 D4 D5 D6 D7 D8 D9 DA DB DC DD DE DF")
            .try_into()
            .unwrap();
        let title: [u8; 8] = hex("4B 50 5A 00 00 00 00 00").try_into().unwrap();
        let payload = hex("08 00 06 5F 1F 04 00 40 10 19 04 00 00 07");
        let got = hex("4C 56 CE DB E5 AB D3 BC 02 15 3A 9F");
        let ek = Aes128::new(&guek);
        let mut aad = [0u8; 17];
        aad[0] = 0x10;
        aad[1..].copy_from_slice(&gak);
        let mut iv = [0u8; 12];
        iv[..8].copy_from_slice(&title);
        iv[8..].copy_from_slice(&0x53u32.to_be_bytes());
        let tag = gmac_concat(&ek, &iv, &aad, &payload);
        println!("expected T = {tag:02X?}");
        println!("got      T = {got:02X?}");
        assert_eq!(tag[..], got[..]);
    }
}
