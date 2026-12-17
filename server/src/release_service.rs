//! COSEM-RELEASE service (Green Book 9.3.3): RLRQ → RLRE, including the secured
//! release (`glo-initiateRequest`/`glo-initiateResponse` in `user-information`).
//! Child of the crate root: uses `LogicalDevice` internals via `super`.
//! Entry point: `LogicalDevice::handle_release` (from `dispatch`).

use super::*;
/// `user-information` to put into the RLRE for an RLRQ (Green Book 9.3.3, 9.4.5.2).
#[cfg_attr(not(feature = "hls-gmac"), allow(dead_code))]
pub(super) enum ReleaseUi {
    /// Plain release: the RLRE has no `user-information`.
    Plain,
    /// Secured release: the RLRE must carry the ciphered `glo-initiateResponse`
    /// in `out[..n]`, mirroring the RLRQ's ciphered `glo-initiateRequest`.
    Ciphered(usize),
    /// The RLRQ must be silently discarded (the secured release could not be
    /// verified); the AA stays `Associated`.
    Discard,
}

impl<const N: usize> LogicalDevice<N> {
    /// RLRQ → RLRE: confirm the association release.
    ///
    /// `Some(n)` — an `n`-byte RLRE is written into `tx`, the release is confirmed on
    /// the wire and the session becomes `Disconnecting`.
    ///
    /// `None` — no response is sent (`process_request` suppresses it) and the session
    /// state is left untouched: the APDU was discarded (not an RLRQ, no AA
    /// established, a secured release that cannot be verified, or the RLRE cannot be
    /// encoded). The client then confirms the release locally by its own time-out
    /// (Green Book 9.3.3 lists that `.confirm` variant explicitly).
    pub(super) fn handle_release(
        &mut self,
        settings: &mut Settings,
        apdu: &[u8],
        tx: &mut ArrayBuffer<TX_BUF>,
    ) -> Option<usize> {
        // A release outside an established AA is meaningless: the frame carries the
        // wPort of a non-associated client (it was dispatched from a throw-away Idle
        // context) — there is nothing to release and nothing to confirm.
        if settings.state.assoc() == AssociationState::Idle {
            return None;
        }

        // Green Book 9.3.3: the release `.indication` is generated only for an RLRQ
        // that can be interpreted. Anything else (undecodable BER, another ACSE PDU)
        // is silently discarded: no `.indication`, no RLRE, the AA stays established.
        let rlrq = match ACSEApdu::get(&mut Reader::new(apdu)) {
            Ok(ACSEApdu::Rlrq(rlrq)) => rlrq,
            _ => return None,
        };

        // Secured release (Green Book 9.3.3, 9.4.5.2): a ciphered AA may carry a
        // ciphered `glo-initiateRequest`; the RLRE must then mirror it with a ciphered
        // `glo-initiateResponse`. If it cannot be verified, silently discard the RLRQ
        // (a plain RLRE would confirm an unauthenticated release).
        // Scratch for the secured release: the deciphered `InitiateRequest` and then
        // the ciphered `glo-initiateResponse` are built in the same buffer (reused in
        // `release_user_information`). Sized for the larger: the deciphered request
        // may carry a 32-byte dedicated key (suite 2) → up to ~47 bytes; the ciphered
        // response is 33.
        let mut scratch = [0u8; 64];
        let ui_len =
            match self.release_user_information(settings, rlrq.user_information, &mut scratch) {
                ReleaseUi::Plain => None,
                ReleaseUi::Ciphered(n) => Some(n),
                ReleaseUi::Discard => return None,
            };

        // RLRE (APDU, reason normal) into tx (the WPDU-header offset was made in process_request).
        let rlre = RLREapdu {
            reason: Some(ReleaseResponseReason::Normal),
            user_information: ui_len.map(|n| &scratch[..n]),
        };
        match rlre.put(tx) {
            // Encoded: the release is confirmed on the wire and the session ends.
            Ok(n) => {
                settings.state.set_assoc(AssociationState::Disconnecting);
                Some(n)
            }
            // The reply cannot be produced, so the APDU is dropped (like an undecodable
            // RLRQ): the AA stays as it is and the client confirms the release locally
            // by its own time-out (9.3.3). Unreachable in practice — an RLRE is 5 bytes
            // written from position `WPDU_HEADER_LEN` (8) into `TX_BUF` (1032).
            Err(_) => {
                debug_assert!(false, "RLRE does not fit into tx");
                None
            }
        }
    }

    /// Decide the RLRE `user-information` for an RLRQ (Green Book 9.3.3, 9.4.5.2).
    ///
    /// `Proposed_xDLMS_Context` (carried in the RLRQ `user-information`) is present
    /// only for an AA established with ciphering (9.3.3). So:
    /// - no `user-information` → plain release;
    /// - `user-information` on a **plain** AA → not a valid ciphered
    ///   `InitiateRequest`, so the RLRQ is silently discarded (9.4.5.2);
    /// - `user-information` on a ciphered AA → must decipher; on success the RLRE
    ///   mirrors it with a ciphered `glo-initiateResponse`, otherwise discard.
    ///
    /// A plain RLRE is never sent for an RLRQ that carries `user-information`: that
    /// would confirm an unverified release, defeating the DoS protection.
    ///
    /// `out` is scratch sized for the larger of the two: the deciphered
    /// `InitiateRequest` (it may carry a 32-byte dedicated key → up to ~47 bytes) and
    /// the ciphered `glo-initiateResponse` (33 bytes). The request is deciphered into
    /// `out` first, then overwritten by the response.
    pub(super) fn release_user_information(
        &mut self,
        settings: &Settings,
        ui: Option<&[u8]>,
        out: &mut [u8],
    ) -> ReleaseUi {
        let Some(ui) = ui else {
            return ReleaseUi::Plain;
        };
        if !settings.is_ciphered() {
            return ReleaseUi::Discard;
        }
        #[cfg(feature = "hls-gmac")]
        {
            let Some((sc, _)) = ciphered_initiate::ciphered_initiate_header(ui) else {
                return ReleaseUi::Discard;
            };
            let Some(title) = settings.system_title_c.map(|t| *t.as_bytes()) else {
                return ReleaseUi::Discard;
            };
            // Decipher into `out` (the caller's scratch), validate the APDU, then
            // overwrite `out` with the ciphered response — one buffer serves both.
            let slot = self.security_slot(settings.assoc_idx);
            let Some(n) = self.decipher_initiate_request(ui, title, out, slot) else {
                return ReleaseUi::Discard;
            };
            // The user-information must be a well-formed `InitiateRequest` (the tag
            // `0x01` is validated by the decoder). Bound the reader to the deciphered
            // length so it cannot read stale bytes after the APDU.
            if InitiateRequest::get(&mut Reader::new(&out[..n])).is_err() {
                return ReleaseUi::Discard;
            }
            match self.build_initiate_response_user_information(settings, Some(sc), out) {
                Some(n) => ReleaseUi::Ciphered(n),
                None => ReleaseUi::Discard,
            }
        }
        #[cfg(not(feature = "hls-gmac"))]
        {
            let _ = (ui, out);
            ReleaseUi::Discard
        }
    }
}
