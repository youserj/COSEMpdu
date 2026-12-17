//! Association LN method handlers (ACTION dispatch targets).
//!
//! [`crate::LogicalDevice::handle_action`] keeps the single `match` dispatch point;
//! every method is a separate function here (a dedicated module — so that a
//! large method set does not bloat `lib.rs`).

use cosempdu::apdu::ActionResult;
use cosempdu::axdr::get_length;
use cosempdu::buffer::Reader;
use cosempdu::data::Data;
use cosempdu::stream::StreamDecoder;
use dlms1::ic::association_ln::ATTR_SECRET;
use dlms1::ic::security_setup::ATTR_SECURITY_POLICY;

#[cfg(feature = "hls-gmac")]
use crate::crypto::{aes128_unwrap, Aes128};
use crate::{LogicalDevice, RomKind, Settings};

/// Maximum size of a method return parameter (HLS pass 4 `f(CtoS)` is 17 bytes).
pub(crate) const ACTION_RETURN_MAX: usize = 24;

/// A method's return parameter: an A-XDR `data` value (octet-string body).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ActionReturn {
    pub buf: [u8; ACTION_RETURN_MAX],
    pub len: usize,
}

/// Outcome of a method handler: `Ok(None)` is the `Action-Result` `success` (0)
/// without a return parameter; `Ok(Some(_))` carries a return parameter;
/// `Err(result)` means the method was not performed and carries the reason.
///
/// Transport/APDU errors do not belong here: the request is already parsed by
/// [`crate::LogicalDevice::process_action`] before the handler runs. `hardware-fault` is
/// reserved for server-side defects (a codec that cannot stream, a missing
/// slot), never for malformed client parameters — those are `type-unmatched`.
pub(crate) type ActionOutcome = Result<Option<ActionReturn>, ActionResult>;

/// Invocation parameters of a single-argument method: a bare A-XDR value
/// (e.g. `octet-string`) or a `structure` with exactly one element.
///
/// Returns the A-XDR value (tag included) for [`StreamDecoder`]; `Err` is always
/// `type-unmatched` — it is the client's encoding that does not match.
fn single_parameter(raw: &[u8]) -> Result<&[u8], ActionResult> {
    match raw.first().copied() {
        // Bare value.
        Some(tag) if tag != 0x02 => Ok(raw),
        // `structure`: take the single element, drop the tag and the count.
        Some(_) => {
            let mut r = Reader::new(raw);
            r.get_u8().map_err(|_| ActionResult::TypeUnmatched)?;
            if get_length(&mut r).map_err(|_| ActionResult::TypeUnmatched)? != 1 {
                return Err(ActionResult::TypeUnmatched);
            }
            Ok(r.remaining_bytes())
        }
        None => Err(ActionResult::TypeUnmatched),
    }
}

/// The `Action-Result` for the response: `Ok(_)` is `success`, `Err` carries the
/// reason as-is.
pub(crate) fn action_result(outcome: &ActionOutcome) -> ActionResult {
    match outcome {
        Ok(_) => ActionResult::Success,
        Err(result) => *result,
    }
}

impl<const N: usize> LogicalDevice<N> {
    /// Security setup method 1 `security_activate`: strengthen the association's
    /// `security_policy` (Blue Book 6.2.36).
    ///
    /// `data ::= enum` (same bits as the `security_policy` attribute). Protection
    /// kinds may only be **added**, never removed: the requested value must be a
    /// superset of the current one, otherwise the invocation fails. Reserved bits
    /// 0/1 must be 0. The new policy applies on a successful confirmation.
    pub(crate) fn security_activate(
        &mut self,
        settings: &Settings,
        index: u16,
        params: Option<Reader<'_>>,
    ) -> ActionOutcome {
        // Only the Security setup referenced by the current association.
        if settings.assoc_idx == u8::MAX {
            return Err(ActionResult::ScopeOfAccessViolated);
        }
        let target = self.objects[index as usize].obis();
        if self.security_setup_reference(settings.assoc_idx) != Some(target) {
            return Err(ActionResult::ScopeOfAccessViolated);
        }

        // Decode `enum` (tag 0x16) + value; `structure { enum }` is unwrapped.
        let raw = params.ok_or(ActionResult::TypeUnmatched)?.remaining_bytes();
        let raw = single_parameter(raw)?;
        let mut r = Reader::new(raw);
        if r.get_u8().map_err(|_| ActionResult::TypeUnmatched)? != 0x16 {
            return Err(ActionResult::TypeUnmatched);
        }
        let requested = r.get_u8().map_err(|_| ActionResult::TypeUnmatched)?;
        // Bits 0 and 1 are unused and shall be 0 (Blue Book 6.2.36).
        if requested & 0b11 != 0 {
            return Err(ActionResult::TypeUnmatched);
        }

        let desc = self
            .attr(index, ATTR_SECURITY_POLICY)
            .ok_or(ActionResult::ObjectUndefined)?;
        let RomKind::Persistent(slot) = desc.kind else {
            return Err(ActionResult::HardwareFault);
        };
        let current = self
            .mutable
            .get(slot as usize)
            .and_then(|c| c.as_deref())
            .and_then(|codec| codec.enum_value())
            .ok_or(ActionResult::HardwareFault)?;

        // Strengthening only: every currently required protection must stay.
        if current & !requested != 0 {
            return Err(ActionResult::ReadWriteDenied);
        }

        if requested != current {
            let codec = self
                .mutable
                .get_mut(slot as usize)
                .and_then(|c| c.as_deref_mut())
                .ok_or(ActionResult::HardwareFault)?;
            codec
                .assign(&Data::Enum(requested))
                .map_err(|_| ActionResult::HardwareFault)?;
            self.mark_persistent_dirty(slot);
        }
        Ok(None)
    }

    /// Association LN method 2 `change_HLS_secret`: set the association's
    /// `secret` (attr 7).
    ///
    /// Invocation parameters are the new secret as an `octet-string` (or a
    /// `structure { octet-string }`, for interoperability). Allowed only for
    /// the current association and only when authenticated.
    pub(crate) fn change_hls_secret(
        &mut self,
        settings: &Settings,
        index: u16,
        params: Option<Reader<'_>>,
    ) -> ActionOutcome {
        // The registry checks client level/auth (`MethodAccess`); here we
        // additionally require the current association (a session can only be
        // associated with the object of its client_SAP).
        if settings.assoc_idx == u8::MAX || u16::from(settings.assoc_idx) != index {
            return Err(ActionResult::ScopeOfAccessViolated);
        }

        let desc = self
            .attr(index, ATTR_SECRET)
            .ok_or(ActionResult::ObjectUndefined)?;
        // A non-persistent `secret` is a catalog defect, not a client error.
        let RomKind::Persistent(slot) = desc.kind else {
            return Err(ActionResult::HardwareFault);
        };

        let raw = params.ok_or(ActionResult::TypeUnmatched)?.remaining_bytes();
        let value = single_parameter(raw)?;

        // Write the value straight into the attribute slot: the method is the
        // write path for `secret` (the attribute itself is read-only).
        let codec = self
            .mutable
            .get_mut(slot as usize)
            .and_then(|c| c.as_deref_mut())
            .ok_or(ActionResult::HardwareFault)?;
        let sink = codec.stream_sink().ok_or(ActionResult::HardwareFault)?;
        let mut decoder = StreamDecoder::new(sink);
        decoder
            .push(value)
            .and_then(|()| decoder.finish())
            .map_err(|_| ActionResult::TypeUnmatched)?;
        // The method writes a `Persistent` attribute directly (not via `stream_set`):
        // flag the slot for the next batched NVM flush.
        self.mark_persistent_dirty(slot);
        Ok(None)
    }

    /// Security setup method 2 `key_transfer`: unwrap and install the global
    /// keys (`KEK`, `GUEK`, `GBEK`, `GAK`) from
    /// `data ::= array key_transfer_data`, where
    /// `key_transfer_data ::= structure { key_id: enum, key_wrapped: octet-string }`.
    ///
    /// The keys are unwrapped with AES-128 key wrap and the **current** master
    /// key (`KEK`); all keys are staged and committed only if every entry
    /// unwraps (Blue Book: on failure the keys are not changed — this also
    /// applies to the master key itself). Only the Security setup referenced by
    /// the current association (`security_setup_reference`, attr 9) may be
    /// written.
    ///
    /// Security suite 2 (AES-256 keys) is not supported yet: such a transfer is
    /// rejected. Without the `hls-gmac` feature there is no AES backend, so the
    /// method reports `object-unavailable`.
    #[cfg(not(feature = "hls-gmac"))]
    pub(crate) fn key_transfer(
        &mut self,
        settings: &Settings,
        index: u16,
        params: Option<Reader<'_>>,
    ) -> ActionOutcome {
        let _ = (settings, index, params);
        Err(ActionResult::ObjectUnavailable)
    }

    /// Security setup method 2 `key_transfer` with the `hls-gmac` AES backend.
    #[cfg(feature = "hls-gmac")]
    pub(crate) fn key_transfer(
        &mut self,
        settings: &Settings,
        index: u16,
        params: Option<Reader<'_>>,
    ) -> ActionOutcome {
        // One Association -> one Security setup: only the referenced object
        // may be written through this AA.
        if settings.assoc_idx == u8::MAX {
            return Err(ActionResult::ScopeOfAccessViolated);
        }
        let target = self.objects[index as usize].obis();
        if self.security_setup_reference(settings.assoc_idx) != Some(target) {
            return Err(ActionResult::ScopeOfAccessViolated);
        }
        // Operate only on the slot provisioned for the referenced object; an
        // unprovisioned (custom) Security setup is rejected fail-closed.
        let Some(setup_slot) = self.security.resolve(&target) else {
            return Err(ActionResult::ScopeOfAccessViolated);
        };

        let raw = params.ok_or(ActionResult::TypeUnmatched)?.remaining_bytes();
        let raw = single_parameter(raw)?;
        let mut r = Reader::new(raw);

        // array { k } of key_transfer_data.
        if r.get_u8().map_err(|_| ActionResult::TypeUnmatched)? != 0x01 {
            return Err(ActionResult::TypeUnmatched);
        }
        let count = get_length(&mut r).map_err(|_| ActionResult::TypeUnmatched)?;

        // Stage into a copy; unwrap with the *current* KEK (even if the
        // master key itself is being replaced).
        let mut next = self.security.get(setup_slot).keys;
        let kek = Aes128::new(&self.security.get(setup_slot).keys.kek);

        for _ in 0..count {
            // structure { key_id, key_wrapped }.
            if r.get_u8().map_err(|_| ActionResult::TypeUnmatched)? != 0x02 {
                return Err(ActionResult::TypeUnmatched);
            }
            if get_length(&mut r).map_err(|_| ActionResult::TypeUnmatched)? != 2 {
                return Err(ActionResult::TypeUnmatched);
            }
            // key_id: enum (tag 0x16, one octet).
            if r.get_u8().map_err(|_| ActionResult::TypeUnmatched)? != 0x16 {
                return Err(ActionResult::TypeUnmatched);
            }
            let key_id = r.get_u8().map_err(|_| ActionResult::TypeUnmatched)?;
            // key_wrapped: octet-string.
            if r.get_u8().map_err(|_| ActionResult::TypeUnmatched)? != 0x09 {
                return Err(ActionResult::TypeUnmatched);
            }
            let len = get_length(&mut r).map_err(|_| ActionResult::TypeUnmatched)?;
            let wrapped = r.read(len).map_err(|_| ActionResult::TypeUnmatched)?;

            // 16-byte keys only (suites 0/1); a 32-byte unwrap means suite 2,
            // which needs AES-256 — unsupported.
            let mut key = [0u8; 16];
            if aes128_unwrap(&kek, wrapped, &mut key) != Some(16) {
                crate::wipe::secure_wipe(&mut key);
                return Err(ActionResult::ReadWriteDenied);
            }

            match key_id {
                0 => next.guek = key,
                1 => next.gbek = key,
                2 => next.gak = key,
                3 => next.kek = key,
                _ => {
                    crate::wipe::secure_wipe(&mut key);
                    return Err(ActionResult::TypeUnmatched);
                }
            }
            crate::wipe::secure_wipe(&mut key);
        }

        // Sharing GUEK/GAK between Security setups would collide their IV
        // counters (one counter per key, 9.2.3.3.7.3): fail closed.
        if self.security.has_conflicting_guek(setup_slot, &next) {
            return Err(ActionResult::ReadWriteDenied);
        }

        // A new key starts a new invocation-counter sequence on both ends
        // (Green Book 9.2.3.3.7.3). GUEK is the EK and GAK is part of the AAD of
        // every glo-ciphered APDU, so changing either invalidates the old counter.
        #[cfg(feature = "hls-gmac")]
        let glo_rekeyed = {
            let slot = self.security.get_mut(setup_slot);
            let rekeyed = next.guek != slot.keys.guek || next.gak != slot.keys.gak;
            slot.keys = next;
            if rekeyed {
                slot.glo_client_ic = 0;
                slot.glo_server_ic = 0;
                slot.glo_server_reserved = 0;
            }
            rekeyed
        };
        #[cfg(not(feature = "hls-gmac"))]
        {
            self.security.get_mut(setup_slot).keys = next;
        }
        #[cfg(feature = "hls-gmac")]
        self.save_security_keys(setup_slot);
        #[cfg(feature = "hls-gmac")]
        if glo_rekeyed {
            let _ = self.save_invocation_counters(setup_slot);
        }
        // The new keys are committed in RAM; NVM persistence is best effort
        // (keys first, then the reset counters). Wipe the staged copy.
        next.wipe();
        Ok(None)
    }

    /// Pass-4 failure cleanup: drop the AA's GUEK reservation (HLS without a
    /// dedicated key) or free its dedicated-key state.
    #[cfg(feature = "hls-gmac")]
    fn drop_hls_security<const D: usize>(
        &mut self,
        settings: &mut Settings,
        dedicated: &mut crate::DedicatedPool<D>,
    ) {
        if settings.dedicated_slot == crate::NO_SLOT {
            #[cfg(any(feature = "tcp", feature = "ble"))]
            {
                let slot = self.security_slot(settings.assoc_idx);
                self.security.set_guek_owner(slot, None);
            }
        } else {
            dedicated.free(settings.dedicated_slot);
            settings.dedicated_slot = crate::NO_SLOT;
        }
    }

    /// `reply_to_HLS_authentication` without the `hls-gmac` feature: unavailable.
    #[cfg(not(feature = "hls-gmac"))]
    pub(crate) fn reply_to_hls_authentication<const D: usize, const BT: usize, const H: usize>(
        &mut self,
        settings: &mut Settings,
        index: u16,
        params: Option<Reader<'_>>,
        pools: &mut crate::Pools<D, BT, H>,
    ) -> ActionOutcome {
        let _ = (settings, index, params, pools);
        Err(ActionResult::ObjectUnavailable)
    }

    /// Association LN method 1 `reply_to_HLS_authentication` (HLS GMAC, pass 3/4).
    ///
    /// Pass 3: the client sends `f(StoC) = SC || IC || T`. The server recomputes
    /// `T` (AAD `SC || AK || StoC`, IV `Sys-T_client || IC`) with the transferred
    /// GUEK/GAK; on success it returns `f(CtoS) = SC || IC_server || T` (pass 4)
    /// and marks the AA `Associated`. On failure the AA is dropped.
    #[cfg(feature = "hls-gmac")]
    pub(crate) fn reply_to_hls_authentication<const D: usize, const BT: usize, const H: usize>(
        &mut self,
        settings: &mut Settings,
        index: u16,
        params: Option<Reader<'_>>,
        pools: &mut crate::Pools<D, BT, H>,
    ) -> ActionOutcome {
        use crate::crypto::{hls_gmac_f, hls_gmac_tag, HLS_GMAC_F_LEN};

        // Only the current association, only while the HLS handshake is pending.
        if settings.assoc_idx == u8::MAX
            || u16::from(settings.assoc_idx) != index
            || settings.state.assoc() != crate::AssociationState::Associating
        {
            return Err(ActionResult::ScopeOfAccessViolated);
        }
        let (mechanism, stoc, ctos, client_ic) = {
            let Some(handshake) = pools.hls.state(settings) else {
                return Err(ActionResult::ScopeOfAccessViolated);
            };
            (
                handshake.mechanism,
                handshake.stoc,
                handshake.ctos,
                handshake.client_ic,
            )
        };
        if mechanism != cosempdu::acse::MechanismName::HighLevelSecurityGmac as u8
            || stoc.is_empty()
            || ctos.is_empty()
        {
            return Err(ActionResult::ScopeOfAccessViolated);
        }

        // f(StoC): octet-string (or bare) of SC || IC || T.
        let raw = params.ok_or(ActionResult::TypeUnmatched)?.remaining_bytes();
        let raw = single_parameter(raw)?;
        let f: &[u8] = if raw.first() == Some(&0x09) {
            let mut r = Reader::new(raw);
            r.get_u8().map_err(|_| ActionResult::TypeUnmatched)?;
            let len = get_length(&mut r).map_err(|_| ActionResult::TypeUnmatched)?;
            r.read(len).map_err(|_| ActionResult::TypeUnmatched)?
        } else {
            raw
        };
        if f.len() != HLS_GMAC_F_LEN {
            return Err(ActionResult::TypeUnmatched);
        }

        // Client system title (IV = Sys-T || IC).
        let client_title = match settings.system_title_c {
            Some(title) => *title.as_bytes(),
            None => return Err(ActionResult::ReadWriteDenied),
        };
        let sc = f[0];
        let ic = u32::from_be_bytes([f[1], f[2], f[3], f[4]]);

        // SC must match the negotiated security suite (suite id | auth bit).
        let suite_id = self
            .security_suite(settings.assoc_idx)
            .map(|suite| suite.as_u8())
            .unwrap_or(0);
        if sc != (suite_id & 0x0F) | 0x10 {
            return Err(ActionResult::ReadWriteDenied);
        }

        // IC verification of the GUEK decryption function (Green Book
        // 9.2.3.3.7.3): the challenge GMAC uses `IV = Sys-T || IC` with the same
        // GUEK as `glo-*` APDUs, so the counter must be monotonic. The check is
        // against the value at handshake start: when the challenge arrives inside
        // a protected frame, the frame's IC is verified (and `client_glo_ic`
        // advanced) *before* the inner `f(StoC)` is processed. `u32::MAX` cannot
        // advance without wrapping the lowest acceptable value.
        if ic < client_ic || ic == u32::MAX {
            pools.hls.clear(settings);
            self.drop_hls_security(settings, &mut pools.dedicated);
            settings.state.set_assoc(crate::AssociationState::Idle);
            return Err(ActionResult::ReadWriteDenied);
        }

        let slot = self.security_slot(settings.assoc_idx);
        let keys = self.security.get(slot).keys;
        let aes = Aes128::new(&keys.guek);
        let expected = match hls_gmac_tag(&aes, &keys.gak, &client_title, sc, ic, stoc.as_slice()) {
            Some(tag) => tag,
            None => return Err(ActionResult::TypeUnmatched),
        };
        if expected[..] != f[5..] {
            // Authentication failed: drop the AA and release the handshake slot
            // (HLS without a dedicated key) or the dedicated-key state.
            pools.hls.clear(settings);
            self.drop_hls_security(settings, &mut pools.dedicated);
            settings.state.set_assoc(crate::AssociationState::Idle);
            return Err(ActionResult::ReadWriteDenied);
        }

        // The client's IC is consumed: lift the lowest acceptable value
        // (9.2.3.3.7.3). The protecting frame may already have advanced it
        // further, so keep the maximum. `ic != u32::MAX` is guaranteed above.
        {
            let state = self.security.get_mut(slot);
            state.glo_client_ic = state.glo_client_ic.max(ic + 1);
        }
        // The write is batched with the server IC reservation.

        // Pass 4: f(CtoS) with the server system title and a fresh server IC.
        let server_title = self.server_system_title_bytes();
        // Exhausted server IC: encryption must fail (Green Book 9.2.3.3.7.3) —
        // drop the AA like any other pass-4 failure.
        let Some(ic_server) = self.next_glo_ic(slot) else {
            pools.hls.clear(settings);
            self.drop_hls_security(settings, &mut pools.dedicated);
            settings.state.set_assoc(crate::AssociationState::Idle);
            return Err(ActionResult::HardwareFault);
        };
        let mut f_out = [0u8; HLS_GMAC_F_LEN];
        if !hls_gmac_f(
            &aes,
            &keys.gak,
            &server_title,
            sc,
            ic_server,
            ctos.as_slice(),
            &mut f_out,
        ) {
            pools.hls.clear(settings);
            self.drop_hls_security(settings, &mut pools.dedicated);
            settings.state.set_assoc(crate::AssociationState::Idle);
            return Err(ActionResult::HardwareFault);
        }

        pools.hls.clear(settings);
        settings
            .state
            .set_assoc(crate::AssociationState::Associated);
        let mut ret = ActionReturn {
            buf: [0u8; ACTION_RETURN_MAX],
            len: HLS_GMAC_F_LEN,
        };
        ret.buf[..HLS_GMAC_F_LEN].copy_from_slice(&f_out);
        Ok(Some(ret))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OCTETS: [u8; 10] = [0x09, 0x08, b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H'];

    #[test]
    fn bare_value_is_passed_through() {
        assert_eq!(single_parameter(&OCTETS), Ok(&OCTETS[..]));
    }

    #[test]
    fn single_element_structure_is_unwrapped() {
        let raw = [
            0x02, 0x01, 0x09, 0x08, b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H',
        ];
        // Tag and count dropped: the element itself is the parameter.
        assert_eq!(single_parameter(&raw), Ok(&raw[2..]));
    }

    #[test]
    fn malformed_parameters_are_type_unmatched() {
        // No parameters at all.
        assert_eq!(single_parameter(&[]), Err(ActionResult::TypeUnmatched));
        // `structure` truncated right after the tag (no length).
        assert_eq!(single_parameter(&[0x02]), Err(ActionResult::TypeUnmatched));
        // Empty `structure`.
        assert_eq!(
            single_parameter(&[0x02, 0x00]),
            Err(ActionResult::TypeUnmatched)
        );
        // `structure` with two elements: a method takes exactly one.
        assert_eq!(
            single_parameter(&[0x02, 0x02, 0x09, 0x01, b'A', 0x09, 0x01, b'B']),
            Err(ActionResult::TypeUnmatched)
        );
    }

    #[test]
    fn outcome_maps_to_action_result() {
        assert_eq!(action_result(&Ok(None)), ActionResult::Success);
        assert_eq!(
            action_result(&Err(ActionResult::ScopeOfAccessViolated)),
            ActionResult::ScopeOfAccessViolated
        );
    }
}
