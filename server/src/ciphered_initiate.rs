//! Ciphered xDLMS `InitiateRequest`/`InitiateResponse` helpers shared by the
//! COSEM-OPEN (AARQ/AARE) and COSEM-RELEASE (RLRQ/RLRE) services (Green Book
//! 9.2.7.2.4.6). Child of the crate root: uses `LogicalDevice` internals via `super`.

use super::*;
impl<const N: usize> LogicalDevice<N> {
    /// Decipher the AARQ `user-information` when the AA is ciphered: it carries a
    /// `glo-initiateRequest` (`0x21`) protected with the global key (Green Book
    /// 9.2.7.2.4.6). Writes the plaintext `InitiateRequest` APDU into `out` and
    /// returns its length. Without the `hls-gmac` feature (no crypto) — `None`.
    ///
    /// EK is GUEK of the Security setup resolved for the AA (`slot`), so the `IC`
    /// is verified against (and advances) that setup's GUEK decryption counter
    /// `glo_client_ic` (9.2.3.3.7.3): a replayed or rolled-back counter fails the
    /// decryption and the AARQ is refused.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    pub(super) fn decipher_initiate_request(
        &mut self,
        ui: &[u8],
        client_title: [u8; 8],
        out: &mut [u8],
        slot: usize,
    ) -> Option<usize> {
        #[cfg(feature = "hls-gmac")]
        {
            use crate::crypto::{
                gcm_ctr_in_place, gcm_decrypt_in_place, gmac_concat, Aes128, GMAC_TAG_LEN,
            };
            let (content_start, content_len, _) = parse_protected_framing(ui, false)?;
            if content_len < 5 {
                return None;
            }
            let content = &ui[content_start..content_start + content_len];
            let sc = content[0];
            if sc & 0xC0 != 0 || sc & 0x0F != 0 {
                return None; // compression / key-set / suite != 0
            }
            let icv = u32::from_be_bytes([content[1], content[2], content[3], content[4]]);
            // IC verification of the GUEK decryption function (9.2.3.3.7.3).
            // An IC equal to the maximum is rejected: the counter cannot advance
            // past it (accepting it would wrap the lowest-acceptable value to 0).
            if icv < self.security.get(slot).glo_client_ic || icv == u32::MAX {
                return None;
            }
            let a = sc & 0x10 != 0;
            let e = sc & 0x20 != 0;
            let tag_len = if a { GMAC_TAG_LEN } else { 0 };
            if content_len - 5 < tag_len {
                return None;
            }
            let body_len = content_len - 5 - tag_len;
            if out.len() < body_len {
                return None;
            }
            out[..body_len].copy_from_slice(&content[5..5 + body_len]);
            let tag = &content[5 + body_len..5 + body_len + tag_len];

            let mut iv = [0u8; 12];
            iv[..8].copy_from_slice(&client_title);
            iv[8..].copy_from_slice(&icv.to_be_bytes());
            let ek = Aes128::new(&self.security.get(slot).keys.guek);
            let ak = self.security.get(slot).keys.gak;
            let mut aad = [0u8; 17];
            aad[0] = sc;
            aad[1..].copy_from_slice(&ak);

            let ok = if e && a {
                gcm_decrypt_in_place(&ek, &iv, &aad, &mut out[..body_len], tag)
            } else if e {
                gcm_ctr_in_place(&ek, &iv, &mut out[..body_len]);
                true
            } else if a {
                let t = gmac_concat(&ek, &iv, &aad, &out[..body_len]);
                let mut diff = 0u8;
                for i in 0..GMAC_TAG_LEN {
                    diff |= t[i] ^ tag[i];
                }
                diff == 0
            } else {
                true
            };
            if !ok {
                return None;
            }
            // Successful verification lifts the lowest acceptable value (9.2.3.3.7.3).
            // `icv != u32::MAX` is guaranteed above, so this cannot overflow.
            // The write is batched with the server IC reservation.
            self.security.get_mut(slot).glo_client_ic = icv + 1;
            Some(body_len)
        }
        #[cfg(not(feature = "hls-gmac"))]
        {
            let _ = (ui, client_title, out, slot);
            None
        }
    }

    /// Encode the AARE `user-information` into `out` and return its length.
    ///
    /// Plain AA — the `InitiateResponse` APDU (`0x08`). Ciphered AA — a
    /// `glo-initiateResponse` (`0x28`) protected with the global key, mirroring the
    /// request's A/E/suite (`request_sc`), with a fresh server IC and the server
    /// system title (Green Book 9.2.7.2.4.6). `None` if it does not fit / no crypto.
    #[cfg(any(feature = "tcp", feature = "ble"))]
    pub(super) fn build_initiate_response_user_information(
        &mut self,
        settings: &Settings,
        request_sc: Option<u8>,
        out: &mut [u8],
    ) -> Option<usize> {
        let resp = InitiateResponse::new(settings.conformance, settings.max_receive_pdu());
        let mut plain = [0u8; 40];
        let plen = {
            let mut b = ByteBuffer::new(&mut plain);
            resp.put(&mut b).ok()?
        };
        if !settings.is_ciphered() {
            if out.len() < plen {
                return None;
            }
            out[..plen].copy_from_slice(&plain[..plen]);
            return Some(plen);
        }
        #[cfg(feature = "hls-gmac")]
        {
            use crate::crypto::{
                gcm_ctr_in_place, gcm_encrypt_in_place, gmac_concat, Aes128, GMAC_TAG_LEN,
            };
            let sc = request_sc.unwrap_or(0x30);
            let a = sc & 0x10 != 0;
            let e = sc & 0x20 != 0;
            let tag_len = if a { GMAC_TAG_LEN } else { 0 };
            let ciph_len = 5 + plen + tag_len;
            let lc = axdr_len_size(ciph_len);
            let total = 1 + lc + ciph_len;
            if out.len() < total {
                return None;
            }

            // `None` if the counter is exhausted: an accept-AARE cannot be
            // encrypted, so the AA is not established.
            let slot = self.security_slot(settings.assoc_idx);
            let ic_resp = self.next_glo_ic(slot)?;
            let server_title = self.server_system_title_bytes();
            let mut iv = [0u8; 12];
            iv[..8].copy_from_slice(&server_title);
            iv[8..].copy_from_slice(&ic_resp.to_be_bytes());
            let ak = self.security.get(slot).keys.gak;
            let ek = Aes128::new(&self.security.get(slot).keys.guek);
            let mut aad = [0u8; 17];
            aad[0] = sc;
            aad[1..].copy_from_slice(&ak);

            out[0] = 0x28; // glo-initiateResponse
            let mut p = 1;
            p += write_axdr_len(&mut out[p..], ciph_len);
            out[p] = sc;
            out[p + 1..p + 5].copy_from_slice(&ic_resp.to_be_bytes());
            let payload = p + 5;
            out[payload..payload + plen].copy_from_slice(&plain[..plen]);

            let auth: Option<[u8; GMAC_TAG_LEN]> = if e && a {
                let mut t = [0u8; GMAC_TAG_LEN];
                gcm_encrypt_in_place(&ek, &iv, &aad, &mut out[payload..payload + plen], &mut t);
                Some(t)
            } else if e {
                gcm_ctr_in_place(&ek, &iv, &mut out[payload..payload + plen]);
                None
            } else if a {
                Some(gmac_concat(&ek, &iv, &aad, &out[payload..payload + plen]))
            } else {
                None
            };
            if let Some(t) = auth {
                out[payload + plen..payload + plen + GMAC_TAG_LEN].copy_from_slice(&t);
            }
            Some(total)
        }
        #[cfg(not(feature = "hls-gmac"))]
        {
            let _ = request_sc;
            None
        }
    }
}

/// The security-control byte and invocation counter of a ciphered
/// `glo-initiateRequest` (`0x21`, AARQ user-information), or `None` if `ui` is not one.
#[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
pub(super) fn ciphered_initiate_header(ui: &[u8]) -> Option<(u8, u32)> {
    if ui.first() != Some(&0x21) {
        return None;
    }
    let (start, len, _) = parse_protected_framing(ui, false)?;
    if len < 5 {
        return None;
    }
    let ic = u32::from_be_bytes([ui[start + 1], ui[start + 2], ui[start + 3], ui[start + 4]]);
    Some((ui[start], ic))
}
