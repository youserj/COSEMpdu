//! COSEM-OPEN service (Green Book 9.3.2): AARQ → AARE, LLS/HLS authentication
//! start and AARE encoding. Child of the crate root: uses `LogicalDevice`
//! internals via `super`. Entry point: `LogicalDevice::process_aarq` (from `dispatch`).

use super::*;
impl<const N: usize> LogicalDevice<N> {
    /// AARQ → AARE: parse the association request, check client_SAP,
    /// application-context and DLMS version; write the AARE (APDU) into tx.
    ///
    /// `Some(n)` — an `n`-byte AARE is in `tx` and is to be sent; `None` — no reply:
    /// the APDU is dropped (encoding failure — unreachable in practice: the AARE is a
    /// few dozen bytes in a `TX_BUF`-sized buffer) or the AA is unconfirmed
    /// (`response_allowed == false`: the AARE is encoded but must not be sent).
    ///
    /// Only an *accepted* AARQ leaves negotiated state in `settings`; a rejection
    /// or a drop resets them to [`Settings::new`] so that the session stays clean
    /// (an undecodable AARQ is dropped, an AARQ with unacceptable syntax is
    /// rejected with an `acse-service-provider` diagnostic — Green Book 9.3.2,
    /// 9.4.4.1).
    #[cfg(any(feature = "tcp", feature = "ble"))]
    pub(super) fn process_aarq<const D: usize, const BT: usize, const H: usize>(
        &mut self,
        settings: &mut Settings,
        apdu: &[u8],
        tx: &mut ArrayBuffer<TX_BUF>,
        client_address: u16,
        can_associate: bool,
        conn_id: usize,
        pools: &mut Pools<D, BT, H>,
    ) -> Option<usize> {
        // Green Book 9.3.2: the `.indication` primitive is generated only for a
        // correctly formatted AARQ. An undecodable one is discarded (the AARE
        // would have to echo `application-context-name`, which is unknown here):
        // the AA is not established and the session stays `Idle`.
        let aarq = {
            let mut r = Reader::new(apdu);
            // TODO: the whole AARQapdu is decoded here, but only
            // application_context_name, user_information and calling_ap_title are used.
            // The remaining fields (called-AP-title, invocation-id, authentication-value
            // etc.) are not needed yet. When they are — decide whether to store
            // them owned in Settings (grows the persistent Session RAM) or introduce
            // a partial decoder (saves ~120 B of transient stack).
            match AARQapdu::get(&mut r) {
                Ok(aarq) => aarq,
                Err(_) => return None,
            }
        };

        // The AARE echoes the proposed application-context-name, so it is needed
        // for the rejections below too (short names are rejected there).
        settings.app_context = aarq.application_context_name;

        // `user-information` carries the xDLMS InitiateRequest: plain (`0x01`) or,
        // for a ciphered AA, a ciphered `glo-initiateRequest` (`0x21`). Missing or
        // malformed → "the AARQ syntax is not acceptable" (9.4.4.1): an AARE with
        // an `acse-service-provider` diagnostic; no `.indication` is issued and
        // the AA is not established.
        let mut initiate_plain = [0u8; 64];
        // The ciphered `glo-initiateRequest` is protected with the GUEK of the
        // AA's Security setup. Resolve it from the client address; an unknown
        // address falls back to the primary slot (the AA lookup below rejects it
        // afterwards anyway).
        let cipher_slot = self
            .assoc_for_client(client_address)
            .map_or(0, |(idx, _)| self.security_slot(idx));
        let req = match aarq.user_information {
            Some(ui) if settings.is_ciphered() => aarq
                .calling_ap_title
                .and_then(|c| SystemTitle::from_slice(c).ok())
                .map(|t| *t.as_bytes())
                .and_then(|title| {
                    self.decipher_initiate_request(ui, title, &mut initiate_plain, cipher_slot)
                })
                .and_then(|plen| {
                    InitiateRequest::get(&mut Reader::new(&initiate_plain[..plen])).ok()
                }),
            Some(ui) => InitiateRequest::get(&mut Reader::new(ui)).ok(),
            None => None,
        };
        // Protection of the incoming InitiateRequest (plain → `None`), used for the
        // policy / dedicated-key checks and for mirroring in the AARE.
        #[cfg(feature = "hls-gmac")]
        let initiate_header = aarq
            .user_information
            .and_then(ciphered_initiate::ciphered_initiate_header);
        let Some(req) = req else {
            // Whether the client waits for an AARE is flagged inside the
            // (unreadable) InitiateRequest; only unconfirmed AAs mark it
            // explicitly, so the reply is sent.
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedPermanent,
                AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven),
                UserInformation::None,
                true,
            );
        };

        // No free association slot: reject as transient instead of accepting an AA
        // that cannot be stored — a successful AARE followed by a forgotten context
        // would desynchronise the client. Precedent: the HLS "scratch busy" reject.
        if !can_associate {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedTransient,
                AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven),
                UserInformation::None,
                req.response_allowed,
            );
        }

        let proposed_dlms_version = req.proposed_dlms_version_number;
        // Negotiated send size: the client's max receive PDU, capped by the server's
        // own send capability on this medium.
        settings.tx_max = core::cmp::min(settings.max_send_pdu(), req.client_max_receive_pdu_size);
        // Authentication chosen by the client (sender-acse-requirements, bit 0).
        settings
            .state
            .set_authenticated(aarq.sender_acse_requirements);

        // Client system-title (calling-AP-title). Invalid length → reject.
        match aarq.calling_ap_title {
            Some(calling) => match SystemTitle::from_slice(calling) {
                Ok(title) => settings.system_title_c = Some(title),
                Err(_) => {
                    return reject_aarq(
                        settings,
                        tx,
                        AssociationResult::RejectedPermanent,
                        AssociateSourceDiagnostic::ServiceUser(
                            AcseServiceUser::CallingApTitleNotRecognized,
                        ),
                        UserInformation::None,
                        req.response_allowed,
                    );
                }
            },
            None => {
                // With ciphering the calling-AP-title is required (client
                // identifier for key agreement); missing → no-reason-given.
                if settings.is_ciphered() {
                    return reject_aarq(
                        settings,
                        tx,
                        AssociationResult::RejectedPermanent,
                        AssociateSourceDiagnostic::ServiceProvider(
                            AcseServiceProvider::NoReasonGiven,
                        ),
                        UserInformation::None,
                        req.response_allowed,
                    );
                }
                settings.system_title_c = None;
            }
        }

        // called-AP-title check: if the client explicitly names a title,
        // it must match the server-system-title (otherwise called-AP-title-not-recognized).
        if let Some(called) = aarq.called_ap_title {
            if &self.server_system_title_bytes()[..] != called {
                return reject_aarq(
                    settings,
                    tx,
                    AssociationResult::RejectedPermanent,
                    AssociateSourceDiagnostic::ServiceUser(
                        AcseServiceUser::CalledApTitleNotRecognized,
                    ),
                    UserInformation::None,
                    req.response_allowed,
                );
            }
        }

        // client_SAP = client address (WPDU `source wPort`, HDLC source address);
        // find the Association LN instance whose `client_SAP` matches it
        // (`associated_partners_id`, attr 3, is computed from that field).
        let (assoc_idx, client_sap) = match self.assoc_for_client(client_address) {
            Some(v) => v,
            None => {
                return reject_aarq(
                    settings,
                    tx,
                    AssociationResult::RejectedPermanent,
                    AssociateSourceDiagnostic::ServiceUser(AcseServiceUser::AuthenticationFailure),
                    UserInformation::None,
                    req.response_allowed,
                );
            }
        };
        settings.assoc_idx = assoc_idx;
        settings.client_sap = client_sap;

        // Negotiate the conformance now that the client level (`client_sap`) and
        // the application context (ciphering) are known. An AA's negotiated
        // conformance is fixed for its lifetime (Green Book 9.1.4.7).
        let conformance = req
            .proposed_conformance
            .intersection(offered_conformance(&self.conformances, settings));
        settings.conformance = conformance;

        // Ciphering (`LN_WITH_CIPHERING`) requires a Security setup for this AA:
        // the referenced object holds the security context (suite/policy/keys) —
        // Green Book 4.5.5, Blue Book 6.2.36. Without a resolvable
        // `security_setup_reference` (attr 9) there is no security context, so
        // reject the AA instead of silently falling back to the defaults.
        if settings.is_ciphered() && self.resolve_security_slot(assoc_idx).is_none() {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedPermanent,
                AssociateSourceDiagnostic::ServiceUser(
                    AcseServiceUser::ApplicationContextNameNotSupported,
                ),
                UserInformation::None,
                req.response_allowed,
            );
        }

        // security_suite comes from the Security setup (attr 3) referenced by
        // the association via security_setup_reference (attr 9). Without a
        // reference (e.g. LLS) the default AesGcm128 remains — unused.
        let security_suite = self
            .security_suite(assoc_idx)
            .unwrap_or(SecuritySuite::AesGcm128);

        // Client dedicated key (only when ciphering; length checked against the suite).
        let dedicated_key = if settings.is_ciphered() {
            req.dedicated_key
                .filter(|k| k.len() == security_suite.key_len())
                .and_then(DedicatedKey::from_slice)
        } else {
            None
        };

        // GUEK exclusivity: this AA protects data with the GUEK of its Security
        // setup if it uses HLS, or ciphering without a dedicated key. The GUEK
        // invocation counters (`SecuritySetupState::glo_server_ic` / `glo_client_ic`)
        // are per setup, so a second AA using the **same** setup's GUEK would make
        // them unresolvable. Reject it as transient — Green Book 9.4.4.1:
        // acse-service-provider, no-reason-given (the same choice as the "HLS
        // scratch busy" and "no free slot" rejects).
        let guek_slot = self.security_slot(assoc_idx);
        let this_uses_guek = dedicated_key.is_none()
            && (settings.is_ciphered()
                || matches!(
                    aarq.mechanism_name,
                    Some(MechanismName::HighLevelSecurityGmac)
                        | Some(MechanismName::HighLevelSecurityEcdsa)
                ));
        if this_uses_guek {
            // One GUEK AA per setup. Any existing owner of this slot is a
            // conflict; a normal reconnect after disconnect finds `None`.
            let conflict = self.security.guek_owner(guek_slot).is_some();
            if conflict {
                return reject_aarq(
                    settings,
                    tx,
                    AssociationResult::RejectedTransient,
                    AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven),
                    UserInformation::None,
                    req.response_allowed,
                );
            }
        }

        // Enforce the InitiateRequest protection rules (Green Book 9.1.4.4):
        // dedicated key ⇒ authenticated+encrypted; security policy minimum.
        #[cfg(feature = "hls-gmac")]
        if let Some(diagnostic) = self.check_initiate_protection(
            settings,
            initiate_header.map(|(sc, _)| sc),
            req.dedicated_key.is_some(),
        ) {
            let ui = UserInformation::Response(InitiateResponse::new(
                settings.conformance,
                settings.max_receive_pdu(),
            ));
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedPermanent,
                AssociateSourceDiagnostic::ServiceUser(diagnostic),
                ui,
                req.response_allowed,
            );
        }

        // The dedicated key is a session key for this AA (Green Book 3.2.62): its
        // state (key + IC pair) is allocated lazily in the `Pools::dedicated`
        // pool when the AA is accepted, so AAs without one pay nothing inline.

        if matches!(
            settings.app_context,
            ApplicationContextName::ShortNameCiphering
                | ApplicationContextName::ShortNameNoCiphering
        ) {
            // Short names are not supported: the AARE echoes LN without ciphering.
            settings.app_context = ApplicationContextName::LogicalNameNoCiphering;
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedPermanent,
                AssociateSourceDiagnostic::ServiceUser(
                    AcseServiceUser::ApplicationContextNameNotSupported,
                ),
                UserInformation::None,
                req.response_allowed,
            );
        }

        if proposed_dlms_version < DLMS_VERSION_NUMBER {
            // Reject: dlms-version-too-low → AARE(RejectedPermanent) +
            // ConfirmedServiceError(initiate-error: dlms-version-too-low).
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedPermanent,
                AssociateSourceDiagnostic::ServiceUser(AcseServiceUser::NoReasonGiven),
                UserInformation::Error(ConfirmedServiceError {
                    tag: confirmed_service_error_tag::INITIATE_ERROR,
                    service_error: SnServiceError::Initiate(Initiate::DlmsVersionTooLow),
                }),
                req.response_allowed,
            );
        }

        // `authentication_mechanism_name` (attr 6) of the selected association:
        // the requested mechanism must match the configured `mechanism_id`
        // **exactly** (Green Book 9.4.4.1: an unacceptable mechanism-name shall
        // refuse the AA). A missing mechanism is accepted only for an anonymous
        // association; an authenticating association additionally requires the
        // authentication functional unit (sender-acse-requirements, bit 0).
        //
        // An unresolvable attr 6 is a catalog invariant violation (caught at
        // compile time for the default catalog and by `debug_assert` in
        // `with_capacity` for custom ones). Fail closed in release builds too:
        // without the declared mechanism the proposed one cannot be validated.
        let Some(expected) = self
            .attr_codec(assoc_idx, ATTR_AUTHENTICATION_MECHANISM_NAME)
            .and_then(|codec| codec.authentication_mechanism())
        else {
            let ui = UserInformation::Response(InitiateResponse::new(
                settings.conformance,
                settings.max_receive_pdu(),
            ));
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedPermanent,
                AssociateSourceDiagnostic::ServiceUser(AcseServiceUser::NoReasonGiven),
                ui,
                req.response_allowed,
            );
        };
        let diagnostic = if expected == MechanismName::LowestLevelSecurity as u8 {
            // Anonymous association: the mechanism may be absent, but if the
            // client names one it must be the lowest-level mechanism.
            match aarq.mechanism_name {
                None => None,
                Some(m) if m as u8 == expected => None,
                Some(_) => Some(AcseServiceUser::AuthenticationMechanismNameNotRecognised),
            }
        } else if !settings.state.authenticated() {
            // The association requires authentication, but the functional unit
            // is not selected → the mechanism name is required (12).
            Some(AcseServiceUser::AuthenticationMechanismNameRequired)
        } else {
            match aarq.mechanism_name {
                None => Some(AcseServiceUser::AuthenticationMechanismNameRequired),
                Some(m) if m as u8 != expected => {
                    Some(AcseServiceUser::AuthenticationMechanismNameNotRecognised)
                }
                Some(_) => None,
            }
        };
        if let Some(diagnostic) = diagnostic {
            // Green Book 9.4.4.1: a rejected AA carries the server's
            // xDLMS context (InitiateResponse) in user-information.
            let ui = UserInformation::Response(InitiateResponse::new(
                settings.conformance,
                settings.max_receive_pdu(),
            ));
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedPermanent,
                AssociateSourceDiagnostic::ServiceUser(diagnostic),
                ui,
                req.response_allowed,
            );
        }

        // Authentication: dispatch by mechanism-name (checked only when
        // authentication is chosen — sender-acse-requirements, bit 0).
        match (settings.state.authenticated(), aarq.mechanism_name) {
            // LLS (LowLevelSecurity = 1): the password from calling-authentication-value
            // is compared against the `secret` attribute (attr 7) of the chosen association.
            (true, Some(MechanismName::LowLevelSecurity)) => {
                if !self.verify_lls_secret(settings, &aarq) {
                    let ui = UserInformation::Response(InitiateResponse::new(
                        settings.conformance,
                        settings.max_receive_pdu(),
                    ));
                    return reject_aarq(
                        settings,
                        tx,
                        AssociationResult::RejectedPermanent,
                        AssociateSourceDiagnostic::ServiceUser(
                            AcseServiceUser::AuthenticationFailure,
                        ),
                        ui,
                        req.response_allowed,
                    );
                }
            }
            // HLS/ECDSA (7) → 4-pass handshake (implemented below).
            #[cfg(any(feature = "ecdsa_p256", feature = "ecdsa_p384"))]
            (true, Some(MechanismName::HighLevelSecurityEcdsa)) => {
                // Allocate the dedicated-key state up front; freed below if the
                // handshake is rejected.
                let mut ded_slot = NO_SLOT;
                if let Some(k) = dedicated_key {
                    match pools.dedicated.alloc(k) {
                        Some(i) => ded_slot = i,
                        None => {
                            return reject_aarq(
                                settings,
                                tx,
                                AssociationResult::RejectedTransient,
                                AssociateSourceDiagnostic::ServiceProvider(
                                    AcseServiceProvider::NoReasonGiven,
                                ),
                                UserInformation::None,
                                req.response_allowed,
                            )
                        }
                    }
                }
                let rng = pools.rng();
                let started = self.start_hls_handshake(
                    settings,
                    &aarq,
                    tx,
                    req.response_allowed,
                    &mut pools.hls,
                    rng,
                );
                if settings.state.assoc() == AssociationState::Associating {
                    settings.dedicated_slot = ded_slot;
                    // Reserve GUEK while the handshake is in progress.
                    if this_uses_guek {
                        self.security.set_guek_owner(
                            guek_slot,
                            Some(GuekOwner {
                                addr: client_address,
                                conn: conn_id,
                            }),
                        );
                    }
                } else {
                    pools.dedicated.free(ded_slot);
                }
                return started;
            }
            // HLS/GMAC (5) → 4-pass handshake with our own AES-128/GMAC.
            #[cfg(feature = "hls-gmac")]
            (true, Some(MechanismName::HighLevelSecurityGmac)) => {
                let mut ded_slot = NO_SLOT;
                if let Some(k) = dedicated_key {
                    match pools.dedicated.alloc(k) {
                        Some(i) => ded_slot = i,
                        None => {
                            return reject_aarq(
                                settings,
                                tx,
                                AssociationResult::RejectedTransient,
                                AssociateSourceDiagnostic::ServiceProvider(
                                    AcseServiceProvider::NoReasonGiven,
                                ),
                                UserInformation::None,
                                req.response_allowed,
                            )
                        }
                    }
                }
                let rng = pools.rng();
                let started = self.start_hls_gmac(
                    settings,
                    &aarq,
                    tx,
                    req.response_allowed,
                    &mut pools.hls,
                    rng,
                );
                if settings.state.assoc() == AssociationState::Associating {
                    settings.dedicated_slot = ded_slot;
                    if this_uses_guek {
                        self.security.set_guek_owner(
                            guek_slot,
                            Some(GuekOwner {
                                addr: client_address,
                                conn: conn_id,
                            }),
                        );
                    }
                } else {
                    pools.dedicated.free(ded_slot);
                }
                return started;
            }
            // Anonymous association with the authentication functional unit
            // selected explicitly: nothing to verify at this layer.
            (true, Some(MechanismName::LowestLevelSecurity)) => {}
            // Any other selected HLS mechanism (GMAC = 5, MD5/SHA-1/SHA-256, or
            // ECDSA without the crypto feature) is not implemented yet. Fail
            // closed instead of silently accepting an unauthenticated AA.
            // TODO: start the GMAC 4-pass handshake here (AES-GCM backend is
            // ready in `crypto.rs`; wiring is the next step).
            (true, Some(_)) => {
                let ui = UserInformation::Response(InitiateResponse::new(
                    settings.conformance,
                    settings.max_receive_pdu(),
                ));
                return reject_aarq(
                    settings,
                    tx,
                    AssociationResult::RejectedPermanent,
                    AssociateSourceDiagnostic::ServiceUser(AcseServiceUser::AuthenticationFailure),
                    ui,
                    req.response_allowed,
                );
            }
            // No authentication functional unit (or its bit is clear, which for
            // an authenticating association was rejected above).
            _ => {}
        }

        // Non-HLS accept: all checks passed — allocate the dedicated-key state now.
        let mut ded_slot = NO_SLOT;
        if let Some(k) = dedicated_key {
            match pools.dedicated.alloc(k) {
                Some(i) => ded_slot = i,
                None => {
                    return reject_aarq(
                        settings,
                        tx,
                        AssociationResult::RejectedTransient,
                        AssociateSourceDiagnostic::ServiceProvider(
                            AcseServiceProvider::NoReasonGiven,
                        ),
                        UserInformation::None,
                        req.response_allowed,
                    )
                }
            }
        }
        settings.dedicated_slot = ded_slot;

        // Association established (the AARE is written to tx; an unconfirmed AA turns
        // it into `None` below). For a ciphered AA the user-information is a
        // Ciphered AA: the AARE user-information is a protected
        // `glo-initiateResponse` mirroring the request; plain otherwise.
        #[cfg(feature = "hls-gmac")]
        let request_sc = initiate_header.map(|(sc, _)| sc);
        #[cfg(not(feature = "hls-gmac"))]
        let request_sc: Option<u8> = None;

        let mut ui_buf = [0u8; 64];
        let ui_len = match self.build_initiate_response_user_information(
            settings,
            request_sc,
            &mut ui_buf,
        ) {
            Some(n) => n,
            None => {
                // Does not fit (should be unreachable) or the GUEK counter is
                // exhausted: no accept-AARE can be produced, so the AA is not
                // established (the client retries; the operator re-establishes keys).
                pools.dedicated.free(ded_slot);
                *settings = Settings::new();
                return None;
            }
        };
        let n = match put_aare(
            tx,
            settings.app_context,
            AssociationResult::Accepted,
            AssociateSourceDiagnostic::ServiceUser(AcseServiceUser::Null),
            UserInformation::Raw(&ui_buf[..ui_len]),
        ) {
            Ok(n) => n,
            // Cannot answer at all: drop the APDU and leave the session clean.
            Err(_) => {
                debug_assert!(false, "AARE does not fit into tx");
                pools.dedicated.free(ded_slot);
                *settings = Settings::new();
                return None;
            }
        };
        settings.state.set_assoc(AssociationState::Associated);
        // Non-HLS GUEK AA is established right away: take the setup's GUEK.
        if this_uses_guek {
            self.security.set_guek_owner(
                guek_slot,
                Some(GuekOwner {
                    addr: client_address,
                    conn: conn_id,
                }),
            );
        }
        // An unconfirmed AA (`response_allowed == false`) gets the AARE encoded but not
        // sent: `None` — nothing to send.
        if req.response_allowed {
            Some(n)
        } else {
            None
        }
    }

    /// LLS: compare the password from `calling-authentication-value` with `secret` (attr 7)
    /// of the chosen association. On a missing secret — fail-closed (`false`).
    #[cfg(any(feature = "tcp", feature = "ble"))]
    fn verify_lls_secret(&self, settings: &Settings, aarq: &AARQapdu<'_>) -> bool {
        let expected = self
            .attr_codec(settings.assoc_idx, ATTR_SECRET)
            .and_then(|codec| codec.octet_string());
        let provided = match aarq.calling_authentication_value {
            Some(AuthenticationValue::CharString(v)) => v,
            Some(AuthenticationValue::BitString(v)) => v,
            None => &[],
        };
        match expected {
            Some(secret) => provided == secret,
            None => false,
        }
    }

    /// Pass 1/2 HLS-handshake (ECDSA, 4-pass): accept CtoS (calling-authentication-value)
    /// and the client certificate (calling-AE-qualifier), generate StoC and reply AARE
    /// (accepted + HLS 0x0E + responding-authentication-value = StoC). Passes 3/4 go through
    /// the ACTION method `reply_to_HLS_authentication` (follow-up: ActionRequest/ActionResponse).
    #[cfg(all(
        any(feature = "tcp", feature = "ble"),
        any(feature = "ecdsa_p256", feature = "ecdsa_p384")
    ))]
    pub(super) fn start_hls_handshake<const H: usize>(
        &mut self,
        settings: &mut Settings,
        aarq: &AARQapdu<'_>,
        tx: &mut ArrayBuffer<TX_BUF>,
        response_allowed: bool,
        hls: &mut HlsPool<H>,
        rng: Option<Rng>,
    ) -> Option<usize> {
        // One handshake per connection: the device-wide pool has its own depth.
        if settings.hls_slot == NO_SLOT && !hls.has_free() {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedTransient,
                AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven),
                UserInformation::None,
                response_allowed,
            );
        }

        // The client certificate is required for HLS (length 64/96 → P256/P384).
        // TODO: confirm that qualifier = only the public key (not system-title || key).
        let qualifier = match aarq.calling_ae_qualifier {
            Some(cert) => CallingAeQualifier::from_slice(cert),
            None => {
                return reject_aarq(
                    settings,
                    tx,
                    AssociationResult::RejectedPermanent,
                    AssociateSourceDiagnostic::ServiceUser(
                        AcseServiceUser::CallingAeQualifierNotRecognized,
                    ),
                    UserInformation::None,
                    response_allowed,
                );
            }
        };
        if matches!(qualifier, CallingAeQualifier::None) {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedPermanent,
                AssociateSourceDiagnostic::ServiceUser(
                    AcseServiceUser::CallingAeQualifierNotRecognized,
                ),
                UserInformation::None,
                response_allowed,
            );
        }

        // CtoS — client challenge from calling-authentication-value (optional;
        // the server needs it for pass 4, where it returns f(CtoS)).
        let ctos = match aarq.calling_authentication_value {
            Some(AuthenticationValue::CharString(v)) => v,
            Some(AuthenticationValue::BitString(v)) => v,
            None => &[],
        };
        // StoC: cryptographically random and different from CtoS (the client
        // must reject equality). No RNG / TRNG failure → fail closed
        // (Green Book 9.2.3.5).
        let Some(fill) = rng else {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedTransient,
                AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven),
                UserInformation::None,
                response_allowed,
            );
        };
        let mut stoc = [0u8; 16];
        if !fill(&mut stoc) {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedTransient,
                AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven),
                UserInformation::None,
                response_allowed,
            );
        }
        if ctos.len() == stoc.len() && ctos == &stoc[..] {
            stoc[0] ^= 1;
        }

        // AARE (pass 2): accepted + HLS success + StoC in responding-authentication-value.
        let server_title = self.server_system_title_bytes();
        let aare = AAREapdu {
            application_context_name: settings.app_context,
            result: AssociationResult::Accepted,
            // TODO: confirm the "HLS success (0x0E)" encoding — probably
            // acse-service-user: authentication-required (14 = 0x0E).
            result_source_diagnostic: AssociateSourceDiagnostic::ServiceUser(
                AcseServiceUser::AuthenticationRequired,
            ),
            responding_ap_title: Some(&server_title),
            responding_ae_qualifier: None,
            responding_ap_invocation_id: None,
            responding_ae_invocation_id: None,
            responder_acse_requirements: Some(&[0x07, 0x80]),
            mechanism_name: None,
            responding_authentication_value: Some(AuthenticationValue::CharString(&stoc)),
            // TODO: a ciphered AA (`LN_WITH_CIPHERING`) should carry a ciphered
            // `glo-initiateResponse` here (see `build_initiate_response_user_information`); the
            // ECDSA + ciphering path is not wired yet (GMAC path is).
            user_information: None,
        };
        // Encode first, commit afterwards: a failed encoding must not leave the
        // handshake scratch claimed (it would reject all later HLS associations).
        let encoded = {
            let n = {
                let mut buf = ByteBuffer::new(tx.as_bytes_mut());
                if buf.set_pos(WPDU_HEADER_LEN).is_ok() {
                    aare.put(&mut buf).ok()
                } else {
                    None
                }
            };
            n.filter(|&n| tx.set_pos(WPDU_HEADER_LEN + n).is_ok())
        };
        let Some(n) = encoded else {
            // Cannot answer: drop the APDU and leave the session clean.
            debug_assert!(false, "AARE does not fit into tx");
            hls.clear(settings);
            *settings = Settings::new();
            return None;
        };

        // Claim a pool slot for the handshake (released after pass 3/4, on RLRQ
        // or on disconnect).
        if !hls.start(settings, MechanismName::HighLevelSecurityEcdsa as u8) {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedTransient,
                AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven),
                UserInformation::None,
                response_allowed,
            );
        }
        let handshake = hls.state_mut(settings).expect("HLS slot allocated above");
        handshake.qualifier = qualifier;
        let len = ctos.len().min(16);
        handshake.ctos.set(&ctos[..len]);
        handshake.stoc.set(&stoc[..16]);
        crate::wipe::secure_wipe(&mut stoc);
        settings.state.set_assoc(AssociationState::Associating);
        // An unconfirmed AA gets the AARE encoded but not sent.
        if response_allowed {
            Some(n)
        } else {
            None
        }
    }

    /// Pass 1/2 HLS handshake for mechanism 5 (GMAC): validate CtoS and the
    /// client system title (IV), generate a random StoC and reply with an AARE
    /// (accepted + `authentication-required` + mechanism 5 + ACSE bit 0 + StoC).
    /// Passes 3/4 go through the ACTION method `reply_to_HLS_authentication`.
    #[cfg(all(any(feature = "tcp", feature = "ble"), feature = "hls-gmac"))]
    fn start_hls_gmac<const H: usize>(
        &mut self,
        settings: &mut Settings,
        aarq: &AARQapdu<'_>,
        tx: &mut ArrayBuffer<TX_BUF>,
        response_allowed: bool,
        hls: &mut HlsPool<H>,
        rng: Option<Rng>,
    ) -> Option<usize> {
        use crate::crypto::HLS_CHALLENGE_MAX;

        // One handshake per connection: the device-wide pool has its own depth.
        if settings.hls_slot == NO_SLOT && !hls.has_free() {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedTransient,
                AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven),
                UserInformation::None,
                response_allowed,
            );
        }

        // The client system title is the fixed IV field for pass 3.
        if settings.system_title_c.is_none() {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedPermanent,
                AssociateSourceDiagnostic::ServiceUser(AcseServiceUser::NoReasonGiven),
                UserInformation::None,
                response_allowed,
            );
        }

        // The server system title is the fixed IV field for pass 4.
        let server_title = self.server_system_title_bytes();

        // CtoS: a random string of 8..64 octets (Green Book Table 42).
        let ctos = match aarq.calling_authentication_value {
            Some(AuthenticationValue::CharString(v)) => v,
            Some(AuthenticationValue::BitString(v)) => v,
            None => &[],
        };
        if ctos.len() < 8 || ctos.len() > HLS_CHALLENGE_MAX {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedPermanent,
                AssociateSourceDiagnostic::ServiceUser(AcseServiceUser::AuthenticationFailure),
                UserInformation::None,
                response_allowed,
            );
        }

        // StoC: random and different from CtoS (the client must reject equality).
        // No RNG / TRNG failure → fail closed (Green Book 9.2.3.5).
        let Some(fill) = rng else {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedTransient,
                AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven),
                UserInformation::None,
                response_allowed,
            );
        };
        let stoc_len = 16;
        let mut stoc = [0u8; HLS_CHALLENGE_MAX];
        if !fill(&mut stoc[..stoc_len]) {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedTransient,
                AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven),
                UserInformation::None,
                response_allowed,
            );
        }
        if ctos.len() == stoc_len && ctos == &stoc[..stoc_len] {
            stoc[0] ^= 1;
        }

        // AARE must carry the negotiated xDLMS context: a plain InitiateResponse, or
        // a ciphered `glo-initiateResponse` for a ciphered AA.
        let request_sc = if settings.is_ciphered() {
            aarq.user_information
                .and_then(ciphered_initiate::ciphered_initiate_header)
                .map(|(sc, _)| sc)
        } else {
            None
        };
        let mut ui = [0u8; 64];
        let ui_len =
            self.build_initiate_response_user_information(settings, request_sc, &mut ui)?;

        let aare = AAREapdu {
            application_context_name: settings.app_context,
            result: AssociationResult::Accepted,
            // HLS success: acse-service-user authentication-required (0x0E).
            result_source_diagnostic: AssociateSourceDiagnostic::ServiceUser(
                AcseServiceUser::AuthenticationRequired,
            ),
            responding_ap_title: Some(&server_title),
            responding_ae_qualifier: None,
            responding_ap_invocation_id: None,
            responding_ae_invocation_id: None,
            responder_acse_requirements: Some(&[0x07, 0x80]),
            mechanism_name: Some(MechanismName::HighLevelSecurityGmac),
            responding_authentication_value: Some(AuthenticationValue::CharString(
                &stoc[..stoc_len],
            )),
            user_information: Some(&ui[..ui_len]),
        };
        let encoded = {
            let n = {
                let mut buf = ByteBuffer::new(tx.as_bytes_mut());
                if buf.set_pos(WPDU_HEADER_LEN).is_ok() {
                    aare.put(&mut buf).ok()
                } else {
                    None
                }
            };
            n.filter(|&n| tx.set_pos(WPDU_HEADER_LEN + n).is_ok())
        };
        let Some(n) = encoded else {
            debug_assert!(false, "AARE does not fit into tx");
            hls.clear(settings);
            *settings = Settings::new();
            return None;
        };

        // Claim a pool slot until pass 3/4 (released on success/failure, RLRQ or
        // disconnect).
        if !hls.start(settings, MechanismName::HighLevelSecurityGmac as u8) {
            return reject_aarq(
                settings,
                tx,
                AssociationResult::RejectedTransient,
                AssociateSourceDiagnostic::ServiceProvider(AcseServiceProvider::NoReasonGiven),
                UserInformation::None,
                response_allowed,
            );
        }
        let handshake = hls.state_mut(settings).expect("HLS slot allocated above");
        handshake.ctos.set(ctos);
        handshake.stoc.set(&stoc[..stoc_len]);
        crate::wipe::secure_wipe(&mut stoc);
        handshake.client_ic = self
            .security
            .get(self.security_slot(settings.assoc_idx))
            .glo_client_ic;
        settings.state.set_assoc(AssociationState::Associating);
        if response_allowed {
            Some(n)
        } else {
            None
        }
    }
}

/// Expanded `AAREapdu::put` tags: we encode the AARE straight into tx, without
/// an intermediate struct and without a scratch buffer for user-information.
#[cfg(any(feature = "tcp", feature = "ble"))]
const AARE_TAG: Tag = Tag {
    class: Class::Application,
    number: 1,
    constructed: true,
};
#[cfg(any(feature = "tcp", feature = "ble"))]
const CTX_NAME_TAG: Tag = Tag {
    class: Class::Context,
    number: 1,
    constructed: true,
};
#[cfg(any(feature = "tcp", feature = "ble"))]
const UI_TAG: Tag = Tag {
    class: Class::Context,
    number: 30,
    constructed: true,
};

/// user-information encoded inline.
#[cfg(any(feature = "tcp", feature = "ble"))]
enum UserInformation<'a> {
    /// No field.
    None,
    /// `dlms-version-too-low` → ConfirmedServiceError.
    Error(ConfirmedServiceError),
    /// Successful association → InitiateResponse.
    Response(InitiateResponse),
    /// Already-encoded user-information APDU — used for a ciphered AA, where the
    /// field carries a `glo-initiateResponse` (`0x28`) instead of a plain
    /// `InitiateResponse` (Green Book 9.2.7.2.4.6).
    Raw(&'a [u8]),
}

/// Expanded `AAREapdu::put`: the AARE straight into `buf`, user-information inline.
#[cfg(any(feature = "tcp", feature = "ble"))]
fn put_aare<B: WriteBuf>(
    buf: &mut B,
    ctx_name: ApplicationContextName,
    result: AssociationResult,
    diagnostic: AssociateSourceDiagnostic,
    ui: UserInformation<'_>,
) -> cosempdu::Result<usize> {
    with_content(buf, &AARE_TAG, |b| {
        let mut written = 0usize;
        written += with_content(b, &CTX_NAME_TAG, |ib| {
            with_content(ib, &Tag::universal(UniversalTag::ObjectIdentifier), |o| {
                ctx_name.put(o)
            })
        })?;
        written += result.put(b)?;
        written += diagnostic.put(b)?;
        match ui {
            UserInformation::None => {}
            UserInformation::Error(cse) => {
                written += with_content(b, &UI_TAG, |explicit| {
                    with_content(explicit, &Tag::universal(UniversalTag::OctetString), |o| {
                        cse.put(o)
                    })
                })?;
            }
            UserInformation::Response(resp) => {
                written += with_content(b, &UI_TAG, |explicit| {
                    with_content(explicit, &Tag::universal(UniversalTag::OctetString), |o| {
                        resp.put(o)
                    })
                })?;
            }
            UserInformation::Raw(bytes) => {
                written += with_content(b, &UI_TAG, |explicit| {
                    with_content(explicit, &Tag::universal(UniversalTag::OctetString), |o| {
                        Ok(o.write(bytes)?)
                    })
                })?;
            }
        }
        Ok(written)
    })
}

/// Reject the proposed AA: write the AARE (echoing the proposed application
/// context) and leave the session clean.
///
/// Only an *established* association may keep negotiated state in [`Settings`], so
/// a rejection resets them with [`Settings::new`]. If the AARE cannot be encoded
/// the APDU is dropped (`None`) — the state is still clean and the client falls
/// back to its own time-out. `None` is also returned for an unconfirmed AA
/// (`response_allowed == false`): the AARE is encoded but must not be sent.
#[cfg(any(feature = "tcp", feature = "ble"))]
fn reject_aarq(
    settings: &mut Settings,
    tx: &mut ArrayBuffer<TX_BUF>,
    result: AssociationResult,
    diagnostic: AssociateSourceDiagnostic,
    ui: UserInformation<'_>,
    response_allowed: bool,
) -> Option<usize> {
    let n = put_aare(tx, settings.app_context, result, diagnostic, ui).ok();
    *settings = Settings::new();
    if response_allowed {
        n
    } else {
        None
    }
}
