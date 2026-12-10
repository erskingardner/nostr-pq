//! Reason codes (wire §9.1, §10.2). The strings are normative: negative vectors assert them.

macro_rules! codes {
    ($($variant:ident => $s:literal,)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Code { $($variant,)* }

        impl Code {
            pub fn as_str(self) -> &'static str {
                match self { $(Code::$variant => $s,)* }
            }
        }
    };
}

codes! {
    // NIP-01 (§9.1 step 1, §10.2 step 1)
    BadEventJson => "bad_event_json",
    BadEventId => "bad_event_id",
    BadEventSig => "bad_event_sig",
    // Key-state (§9.1 steps 2–6)
    WrongKind => "wrong_kind",
    BadContent => "bad_content",
    BadTagStructure => "bad_tag_structure",
    BadVersion => "bad_version",
    BadEncoding => "bad_encoding",
    UnsupportedAlg => "unsupported_alg",
    BadHome => "bad_home",
    KeyIdMismatch => "key_id_mismatch",
    BadHotPk => "bad_hot_pk",
    HotNotSorted => "hot_not_sorted",
    BadHotStatus => "bad_hot_status",
    ExpMissing => "exp_missing",
    ExpTooLong => "exp_too_long",
    TimeAfterCreatedAt => "time_after_created_at",
    HotMinViolation => "hot_min_violation",
    SunsetViolation => "sunset_violation",
    PqIdMismatch => "pq_id_mismatch",
    PqIdOnCurve => "pq_id_on_curve",
    PqIdNonceNotMinimal => "pq_id_nonce_not_minimal",
    BadRootsig => "bad_rootsig",
    // Daily events (§10.2 steps 2–5)
    RootsigInDailyEvent => "rootsig_in_daily_event",
    MultiplePqIdTags => "multiple_pq_id_tags",
    BadPqIdTag => "bad_pq_id_tag",
    MultiplePqsig => "multiple_pqsig",
    PqsigNotLast => "pqsig_not_last",
    BadPqsigTag => "bad_pqsig_tag",
    PqsigWithoutPqId => "pqsig_without_pq_id",
    UnknownKeyId => "unknown_key_id",
    AlgMismatch => "alg_mismatch",
    BadPqsig => "bad_pqsig",
    NotAuthorized => "not_authorized",
    AfterKeyEnd => "after_key_end",
}

impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
