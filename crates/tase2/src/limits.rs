// SPDX-License-Identifier: GPL-3.0-or-later

//! Limits that keep the memory and the work of a decoder bounded.

/// The limits of the decoders. They apply in both modes.
///
/// ```
/// use tase2::limits::Limits;
///
/// let limits = Limits::default().with_pdu_size(8_000).with_max_ber_depth(16);
/// assert_eq!(limits.max_ber_elements, 4_000);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Limits {
    /// The maximum length of a TPKT, in octets, with its header. A TPKT has at least 7 octets, so a
    /// value below 7 rejects each one.
    pub max_tpkt_len: u16,
    /// The maximum nesting depth of BER elements.
    pub max_ber_depth: u8,
    /// The maximum number of BER elements in one PDU.
    pub max_ber_elements: u32,
    /// The maximum length of the reassembled data of one PDU, in octets.
    pub max_tsdu_len: u32,
    /// The maximum number of fragments of one PDU.
    pub max_tsdu_fragments: u16,
    /// The maximum number of presentation contexts in one connection.
    pub max_presentation_contexts: u8,
    /// The maximum nesting depth of MMS data. A value that is not inside another one has the depth
    /// 1.
    pub max_mms_data_depth: u8,
    /// The maximum length of the content of one MMS data value, in octets. The limit does not apply
    /// to a structure or an array, only to each value inside it.
    pub max_mms_value_len: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

impl Limits {
    /// Makes the default limits. A constant can use this function, but not [`Default`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_tpkt_len: 65_535,
            max_ber_depth: 32,
            max_ber_elements: 32_768,
            max_tsdu_len: 16_777_216,
            max_tsdu_fragments: 256,
            max_presentation_contexts: 64,
            max_mms_data_depth: 16,
            max_mms_value_len: 1_048_576,
        }
    }

    /// Sets the maximum number of BER elements from the negotiated PDU size, in octets.
    ///
    /// An element has at least two octets, so a PDU has at most `pdu_size / 2` elements.
    ///
    /// The limit also applies to each PDU of the presentation layer and of ACSE, and the negotiated
    /// size does not count their elements. A very small size, for example 8 octets, can therefore
    /// reject a correct PDU.
    #[must_use]
    pub const fn with_pdu_size(self, pdu_size: u32) -> Self {
        self.with_max_ber_elements(pdu_size / 2)
    }

    /// Sets [`max_tpkt_len`](Self::max_tpkt_len).
    #[must_use]
    pub const fn with_max_tpkt_len(mut self, value: u16) -> Self {
        self.max_tpkt_len = value;
        self
    }

    /// Sets [`max_ber_depth`](Self::max_ber_depth).
    #[must_use]
    pub const fn with_max_ber_depth(mut self, value: u8) -> Self {
        self.max_ber_depth = value;
        self
    }

    /// Sets [`max_ber_elements`](Self::max_ber_elements).
    #[must_use]
    pub const fn with_max_ber_elements(mut self, value: u32) -> Self {
        self.max_ber_elements = value;
        self
    }

    /// Sets [`max_tsdu_len`](Self::max_tsdu_len).
    #[must_use]
    pub const fn with_max_tsdu_len(mut self, value: u32) -> Self {
        self.max_tsdu_len = value;
        self
    }

    /// Sets [`max_tsdu_fragments`](Self::max_tsdu_fragments).
    #[must_use]
    pub const fn with_max_tsdu_fragments(mut self, value: u16) -> Self {
        self.max_tsdu_fragments = value;
        self
    }

    /// Sets [`max_presentation_contexts`](Self::max_presentation_contexts).
    #[must_use]
    pub const fn with_max_presentation_contexts(mut self, value: u8) -> Self {
        self.max_presentation_contexts = value;
        self
    }

    /// Sets [`max_mms_data_depth`](Self::max_mms_data_depth).
    #[must_use]
    pub const fn with_max_mms_data_depth(mut self, value: u8) -> Self {
        self.max_mms_data_depth = value;
        self
    }

    /// Sets [`max_mms_value_len`](Self::max_mms_value_len).
    #[must_use]
    pub const fn with_max_mms_value_len(mut self, value: u32) -> Self {
        self.max_mms_value_len = value;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_design() {
        let l = Limits::default();
        assert_eq!(
            (l.max_tpkt_len, l.max_ber_depth, l.max_ber_elements),
            (65_535, 32, 32_768)
        );
        assert_eq!(
            (
                l.max_tsdu_len,
                l.max_tsdu_fragments,
                l.max_presentation_contexts
            ),
            (16_777_216, 256, 64)
        );
        assert_eq!((l.max_mms_data_depth, l.max_mms_value_len), (16, 1_048_576));
        assert_eq!(
            Limits::default().with_pdu_size(8_000).max_ber_elements,
            4_000
        );
    }

    #[test]
    fn a_constant_can_hold_the_default_limits() {
        const DEFAULT: Limits = Limits::new();
        const FEW_CONTEXTS: Limits = Limits::new().with_max_presentation_contexts(2);
        assert_eq!(DEFAULT, Limits::default());
        assert_eq!(FEW_CONTEXTS.max_presentation_contexts, 2);
    }

    #[test]
    fn each_setter_changes_its_own_field() {
        let d = Limits::default();
        assert_eq!(
            d.with_max_tpkt_len(1),
            Limits {
                max_tpkt_len: 1,
                ..d
            }
        );
        assert_eq!(
            d.with_max_ber_depth(1),
            Limits {
                max_ber_depth: 1,
                ..d
            }
        );
        assert_eq!(
            d.with_max_ber_elements(1),
            Limits {
                max_ber_elements: 1,
                ..d
            }
        );
        assert_eq!(
            d.with_max_tsdu_len(1),
            Limits {
                max_tsdu_len: 1,
                ..d
            }
        );
        assert_eq!(
            d.with_max_tsdu_fragments(1),
            Limits {
                max_tsdu_fragments: 1,
                ..d
            }
        );
        assert_eq!(
            d.with_max_presentation_contexts(1),
            Limits {
                max_presentation_contexts: 1,
                ..d
            }
        );
        assert_eq!(
            d.with_max_mms_data_depth(1),
            Limits {
                max_mms_data_depth: 1,
                ..d
            }
        );
        assert_eq!(
            d.with_max_mms_value_len(1),
            Limits {
                max_mms_value_len: 1,
                ..d
            }
        );
    }
}
