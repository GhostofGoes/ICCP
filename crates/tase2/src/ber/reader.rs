// SPDX-License-Identifier: GPL-3.0-or-later

//! A reader for a series of elements, with limits (X.690, clause 8.1).

use core::cell::Cell;

use super::{Class, Length, Tag};
use crate::error::{DecodeError, DecodeErrorKind, Layer};
use crate::limits::Limits;

/// The octets that end the content of an indefinite element.
const END_OF_CONTENTS: [u8; 2] = [0x00, 0x00];

/// An element: a tag, a length, and the content.
///
/// The offsets are in octets, from the start of the input of the top reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Tlv<'a> {
    /// The tag.
    pub tag: Tag,
    /// The content. For an indefinite length, it ends before the end-of-contents octets.
    pub content: &'a [u8],
    /// Is `true` if the length is indefinite.
    pub indefinite: bool,
    /// The position of the first tag octet.
    pub offset: usize,
    /// The position of the first content octet.
    pub content_offset: usize,
}

/// The limits on the depth, the number of elements, and the scan work for one PDU.
///
/// The scan work is the number of elements that [`Reader::read`] passes while it looks for the end
/// of an indefinite element. The limit for one PDU is [`Limits::max_ber_elements`] times
/// [`Limits::max_ber_depth`]. A PDU within these two limits never reaches it if each element is
/// read one time.
///
/// The top reader and its nested readers share one budget. Make a new budget for each PDU.
#[derive(Debug)]
pub struct Budget {
    max_depth: u8,
    elements_left: Cell<u32>,
    scan_left: Cell<u64>,
}

impl Budget {
    /// Makes the budget for one PDU, from [`Limits::max_ber_depth`] and
    /// [`Limits::max_ber_elements`].
    #[must_use]
    pub const fn new(limits: &Limits) -> Self {
        Self {
            max_depth: limits.max_ber_depth,
            elements_left: Cell::new(limits.max_ber_elements),
            scan_left: Cell::new(
                (limits.max_ber_elements as u64).saturating_mul(limits.max_ber_depth as u64),
            ),
        }
    }
}

/// Reads a series of elements from a buffer, and borrows their content.
///
/// The reader of a PDU is the top reader. [`enter`](Self::enter) makes a nested reader for the
/// content of an element. An error has the layer [`Layer::Ber`] and the offset of the first tag
/// octet of the element that caused it.
///
/// ```
/// use tase2::ber::{Budget, Reader, Tag};
/// use tase2::limits::Limits;
///
/// let budget = Budget::new(&Limits::default());
/// let mut pdu = Reader::new(&[0x30, 0x03, 0x02, 0x01, 0x05], &budget);
/// let sequence = pdu.read()?;
/// let mut fields = pdu.enter(&sequence)?;
/// let field = fields.read()?;
/// assert_eq!((field.tag, field.content), (Tag::universal(2), &[0x05][..]));
/// assert_eq!((field.offset, field.content_offset), (2, 4));
/// assert!(fields.is_empty() && pdu.is_empty());
/// # Ok::<(), tase2::error::DecodeError>(())
/// ```
#[derive(Debug)]
pub struct Reader<'a, 'b> {
    /// The octets that the reader has not read.
    rest: &'a [u8],
    /// The offset of the end of `rest`, from the start of the input of the top reader.
    end: usize,
    /// The level of the elements in `rest`. It can be one more than the largest `max_depth`.
    level: u16,
    budget: &'b Budget,
}

impl<'a, 'b> Reader<'a, 'b> {
    /// Makes the top reader for a PDU.
    #[must_use]
    pub const fn new(input: &'a [u8], budget: &'b Budget) -> Self {
        Self {
            rest: input,
            end: input.len(),
            level: 1,
            budget,
        }
    }

    /// Returns `true` if no element is left.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Returns the offset of the next octet, from the start of the input of the top reader.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.end.saturating_sub(self.rest.len())
    }

    /// Returns the tag of the next element, or `None` if no element is left.
    ///
    /// The reader does not move, and the element does not count for the limits.
    ///
    /// # Errors
    ///
    /// The kind is [`DecodeErrorKind::Truncated`] or [`DecodeErrorKind::InvalidTag`], for the same
    /// causes as in [`read`](Self::read).
    pub fn peek_tag(&self) -> Result<Option<Tag>, DecodeError> {
        if self.is_empty() {
            return Ok(None);
        }
        self.tag().map(|(tag, _)| Some(tag))
    }

    /// Reads the next element.
    ///
    /// For an indefinite length, the reader looks for the end-of-contents octets, and it moves past
    /// them. This search does not look into nested elements with a definite length.
    ///
    /// After an error, the reader does not move, so a loop must stop at the first error.
    ///
    /// In this search, the input can end where the next element or the end-of-contents octets must
    /// start, or after the first end-of-contents octet. The error then has the offset of the
    /// element that this call reads, even if a nested element also has no end. The error has the
    /// same offset if the scan work goes over its limit. If the input ends in the tag, the length,
    /// or the definite content of a nested element, the error has the offset of that element.
    ///
    /// # Errors
    ///
    /// - [`DecodeErrorKind::Truncated`] if the input of this reader ends before the end of the
    ///   element, or if no element is left.
    /// - [`DecodeErrorKind::InvalidTag`] if a tag is malformed. The universal tag 0 is also
    ///   invalid, except in the two octets that end an indefinite element.
    /// - [`DecodeErrorKind::InvalidLength`] if a length is malformed, or if a primitive element has
    ///   an indefinite length.
    /// - [`DecodeErrorKind::DepthExceeded`] if an element is deeper than
    ///   [`Limits::max_ber_depth`]. See [`enter`](Self::enter).
    /// - [`DecodeErrorKind::ElementLimit`] if the readers of this PDU have already read
    ///   [`Limits::max_ber_elements`] elements, or if the scan work goes over its limit. See
    ///   [`Budget`]. The scan work of a failed call also counts.
    #[inline]
    pub fn read(&mut self) -> Result<Tlv<'a>, DecodeError> {
        let (tag, length, body) = self.header()?;
        let elements_left = self
            .budget
            .elements_left
            .get()
            .checked_sub(1)
            .ok_or_else(|| self.error(DecodeErrorKind::ElementLimit))?;
        let (content_len, end_len) = match length {
            Length::Definite(len) => (len, 0),
            Length::Indefinite => (self.indefinite_content_len(body)?, END_OF_CONTENTS.len()),
        };
        let truncated = || self.error(DecodeErrorKind::Truncated);
        let (content, after) = body.split_at_checked(content_len).ok_or_else(truncated)?;
        let rest = after.get(end_len..).ok_or_else(truncated)?;
        let tlv = Tlv {
            tag,
            content,
            indefinite: length == Length::Indefinite,
            offset: self.offset(),
            content_offset: self.end.saturating_sub(body.len()),
        };
        self.budget.elements_left.set(elements_left);
        self.rest = rest;
        Ok(tlv)
    }

    /// Makes a reader for the content of a constructed element that this reader returned.
    ///
    /// The elements that the top reader reads are at level 1, and each call of `enter` goes one
    /// level deeper. A PDU with [`Limits::max_ber_depth`] levels passes. If the PDU has one more
    /// level, [`read`](Self::read) returns [`DecodeErrorKind::DepthExceeded`] at the first element
    /// of that level. If the element around it has an indefinite length, the `read` of that element
    /// already returns the error.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::InvalidTag`] if the element is primitive.
    pub fn enter(&self, tlv: &Tlv<'a>) -> Result<Reader<'a, 'b>, DecodeError> {
        if !tlv.tag.constructed {
            return Err(error(DecodeErrorKind::InvalidTag, tlv.offset));
        }
        Ok(Self {
            rest: tlv.content,
            end: tlv.content_offset.saturating_add(tlv.content.len()),
            level: self.level.saturating_add(1),
            budget: self.budget,
        })
    }

    /// Decodes the tag of the next element. Returns the tag and the octets after it.
    #[inline]
    fn tag(&self) -> Result<(Tag, &'a [u8]), DecodeError> {
        let (tag, used) = Tag::decode(self.rest).map_err(|kind| self.error(kind))?;
        if tag.class == Class::Universal && tag.number == 0 {
            return Err(self.error(DecodeErrorKind::InvalidTag));
        }
        let after = self.rest.get(used..).unwrap_or_default();
        Ok((tag, after))
    }

    /// Decodes the tag and the length of the next element. Returns them and the octets after them.
    #[inline]
    fn header(&self) -> Result<(Tag, Length, &'a [u8]), DecodeError> {
        let (tag, after_tag) = self.tag()?;
        let (length, used) = Length::decode(after_tag).map_err(|kind| self.error(kind))?;
        if length == Length::Indefinite && !tag.constructed {
            return Err(self.error(DecodeErrorKind::InvalidLength));
        }
        if self.level > u16::from(self.budget.max_depth) {
            return Err(self.error(DecodeErrorKind::DepthExceeded));
        }
        let body = after_tag.get(used..).unwrap_or_default();
        Ok((tag, length, body))
    }

    /// Finds the end of the next element, which has an indefinite length. Returns the length of its
    /// content, without the end-of-contents octets.
    ///
    /// `body` is the input after the header of the element.
    fn indefinite_content_len(&self, body: &'a [u8]) -> Result<usize, DecodeError> {
        let mut scan = Self {
            rest: body,
            level: self.level.saturating_add(1),
            ..*self
        };
        loop {
            if let Some(after) = scan.rest.strip_prefix(&END_OF_CONTENTS) {
                scan.level = scan.level.saturating_sub(1);
                if scan.level == self.level {
                    return Ok(body.len().saturating_sub(scan.rest.len()));
                }
                scan.rest = after;
                continue;
            }
            if END_OF_CONTENTS.starts_with(scan.rest) {
                return Err(self.error(DecodeErrorKind::Truncated));
            }
            let (_, length, nested) = scan.header()?;
            let scan_left = self
                .budget
                .scan_left
                .get()
                .checked_sub(1)
                .ok_or_else(|| self.error(DecodeErrorKind::ElementLimit))?;
            self.budget.scan_left.set(scan_left);
            scan.rest = match length {
                Length::Definite(len) => nested
                    .get(len..)
                    .ok_or_else(|| scan.error(DecodeErrorKind::Truncated))?,
                Length::Indefinite => {
                    scan.level = scan.level.saturating_add(1);
                    nested
                }
            };
        }
    }

    /// Makes an error at the next element.
    const fn error(&self, kind: DecodeErrorKind) -> DecodeError {
        error(kind, self.offset())
    }
}

const fn error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
    DecodeError {
        kind,
        layer: Layer::Ber,
        offset,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::testdata::CONNECT;

    /// Reads each element at each depth, in the order of the input.
    fn walk<'a>(input: &'a [u8], limits: &Limits) -> Result<Vec<Tlv<'a>>, DecodeError> {
        let budget = Budget::new(limits);
        let mut open = vec![Reader::new(input, &budget)];
        let mut elements = Vec::new();
        while let Some(reader) = open.last_mut() {
            if reader.is_empty() {
                open.pop();
                continue;
            }
            let tlv = reader.read()?;
            elements.push(tlv);
            if tlv.tag.constructed {
                let nested = reader.enter(&tlv)?;
                open.push(nested);
            }
        }
        Ok(elements)
    }

    /// Reads each element at each depth, and returns the count.
    fn read_all(input: &[u8], limits: &Limits) -> Result<usize, DecodeError> {
        walk(input, limits).map(|elements| elements.len())
    }

    fn ber_error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
        DecodeError {
            kind,
            layer: Layer::Ber,
            offset,
        }
    }

    #[test]
    fn reads_definite_and_indefinite_content() {
        let budget = Budget::new(&Limits::default());
        let mut r = Reader::new(
            &[0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00, 0x04, 0x00],
            &budget,
        );
        let seq = r.read().unwrap();
        assert_eq!(
            (seq.tag, seq.content, seq.indefinite),
            (
                Tag::universal(16).constructed(),
                &[0x02, 0x01, 0x05][..],
                true
            )
        );
        assert_eq!((seq.offset, r.offset()), (0, 7));
        let string = r.read().unwrap();
        assert_eq!(string.content, &[] as &[u8]);
        assert!(!string.indefinite);
        assert!(r.is_empty());
    }

    #[test]
    fn peek_tag_does_not_move_and_does_not_count() {
        let limits = Limits {
            max_ber_elements: 1,
            ..Limits::default()
        };
        let budget = Budget::new(&limits);
        let mut r = Reader::new(&[0x05, 0x00], &budget);
        for _ in 0..3 {
            assert_eq!(r.peek_tag(), Ok(Some(Tag::universal(5))));
        }
        assert_eq!(r.offset(), 0);
        assert_eq!(r.read().unwrap().tag, Tag::universal(5));
        assert_eq!(r.peek_tag(), Ok(None));

        let r = Reader::new(&[0x00, 0x00], &budget);
        assert_eq!(r.peek_tag(), Err(ber_error(DecodeErrorKind::InvalidTag, 0)));
    }

    #[test]
    fn length_larger_than_input_is_truncated() {
        let err = read_all(
            &[0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x00],
            &Limits::default(),
        )
        .unwrap_err();
        assert_eq!(
            (err.kind, err.layer),
            (DecodeErrorKind::Truncated, Layer::Ber)
        );
    }

    #[test]
    fn deep_nesting_is_refused_in_both_length_forms() {
        let indefinite: Vec<u8> = [0x30, 0x80].repeat(10_000);
        assert_eq!(
            read_all(&indefinite, &Limits::default()).unwrap_err().kind,
            DecodeErrorKind::DepthExceeded
        );
        let mut definite = vec![0x05, 0x00];
        for _ in 0..40 {
            let mut outer = vec![0x30, u8::try_from(definite.len()).unwrap()];
            outer.extend(&definite);
            definite = outer;
        }
        assert_eq!(
            read_all(&definite, &Limits::default()).unwrap_err().kind,
            DecodeErrorKind::DepthExceeded
        );
    }

    /// Nested sequences with indefinite lengths. The innermost one is empty.
    fn nested_indefinite(levels: usize) -> Vec<u8> {
        let mut pdu = [0x30, 0x80].repeat(levels);
        pdu.extend([0x00, 0x00].repeat(levels));
        pdu
    }

    /// Nested sequences with definite lengths of three octets. The innermost one is empty.
    fn nested_definite(levels: usize) -> Vec<u8> {
        let mut pdu = Vec::new();
        for _ in 0..levels {
            let [high, low] = u16::try_from(pdu.len()).unwrap().to_be_bytes();
            let mut outer = vec![0x30, 0x82, high, low];
            outer.extend(&pdu);
            pdu = outer;
        }
        pdu
    }

    #[test]
    fn the_depth_limit_is_the_number_of_levels_that_pass() {
        // Each row has the offset of the first tag that is over the limit, in both forms.
        for (max, indefinite_offset, definite_offset) in
            [(1, 2, 4), (32, 64, 128), (255, 510, 1020)]
        {
            let limits = Limits {
                max_ber_depth: max,
                ..Limits::default()
            };
            let passes = usize::from(max);
            let fails = passes.checked_add(1).unwrap();
            assert_eq!(read_all(&nested_indefinite(passes), &limits), Ok(passes));
            assert_eq!(read_all(&nested_definite(passes), &limits), Ok(passes));
            assert_eq!(
                read_all(&nested_indefinite(fails), &limits),
                Err(ber_error(DecodeErrorKind::DepthExceeded, indefinite_offset))
            );
            assert_eq!(
                read_all(&nested_definite(fails), &limits),
                Err(ber_error(DecodeErrorKind::DepthExceeded, definite_offset))
            );
        }
    }

    #[test]
    fn the_scan_of_an_indefinite_element_applies_the_depth_limit() {
        let limits = Limits {
            max_ber_depth: 2,
            ..Limits::default()
        };
        let budget = Budget::new(&limits);
        // The first `read` finds the third level, before a nested reader exists.
        assert_eq!(
            Reader::new(&nested_indefinite(3), &budget).read(),
            Err(ber_error(DecodeErrorKind::DepthExceeded, 4))
        );
        // The scan goes one level up at each end-of-contents: this input has two levels.
        let siblings = [
            0x30, 0x80, 0x30, 0x80, 0x00, 0x00, 0x30, 0x80, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(read_all(&siblings, &limits), Ok(3));
    }

    #[test]
    fn element_limit_applies_to_the_whole_pdu() {
        let limits = Limits {
            max_ber_elements: 3,
            ..Limits::default()
        };
        assert_eq!(
            read_all(&[0x05, 0x00].repeat(4), &limits).unwrap_err().kind,
            DecodeErrorKind::ElementLimit
        );
    }

    #[test]
    fn all_depths_share_one_element_budget() {
        let limits = Limits {
            max_ber_elements: 3,
            ..Limits::default()
        };
        assert_eq!(
            read_all(&[0x30, 0x02, 0x05, 0x00, 0x05, 0x00], &limits),
            Ok(3)
        );
        // The scan for the end of the outer element does not use this budget.
        assert_eq!(
            read_all(&[0x30, 0x80, 0x05, 0x00, 0x05, 0x00, 0x00, 0x00], &limits),
            Ok(3)
        );
        assert_eq!(
            read_all(&[0x30, 0x02, 0x05, 0x00, 0x30, 0x02, 0x05, 0x00], &limits),
            Err(ber_error(DecodeErrorKind::ElementLimit, 6))
        );
    }

    #[test]
    fn a_pdu_at_both_limits_is_within_the_scan_allowance() {
        let limits = Limits {
            max_ber_elements: 10,
            max_ber_depth: 4,
            ..Limits::default()
        };
        // Three levels around seven empty elements, all with indefinite lengths.
        let mut pdu = [0x30, 0x80].repeat(3);
        pdu.extend([0x30, 0x80, 0x00, 0x00].repeat(7));
        pdu.extend([0x00, 0x00].repeat(3));
        assert_eq!(read_all(&pdu, &limits), Ok(10));
    }

    /// An indefinite element that holds this number of empty elements.
    fn indefinite_group(elements: usize) -> Vec<u8> {
        let mut group = vec![0x30, 0x80];
        group.extend([0x05, 0x00].repeat(elements));
        group.extend([0x00, 0x00]);
        group
    }

    #[test]
    fn one_scan_stops_at_the_allowance() {
        // The allowance is 6.
        let limits = Limits {
            max_ber_elements: 3,
            max_ber_depth: 2,
            ..Limits::default()
        };
        let budget = Budget::new(&limits);
        let largest = indefinite_group(6);
        assert_eq!(
            Reader::new(&largest, &budget).read().unwrap().content.len(),
            12
        );

        let budget = Budget::new(&limits);
        let mut pdu = vec![0x05, 0x00];
        pdu.extend(indefinite_group(7));
        let mut r = Reader::new(&pdu, &budget);
        r.read().unwrap();
        assert_eq!(r.read(), Err(ber_error(DecodeErrorKind::ElementLimit, 2)));
    }

    #[test]
    fn all_scans_share_one_allowance() {
        // The allowance is 20. Each scan passes 5 elements, and `read` returns fewer than 10.
        let limits = Limits {
            max_ber_elements: 10,
            max_ber_depth: 2,
            ..Limits::default()
        };
        let budget = Budget::new(&limits);
        let pdu = indefinite_group(5).repeat(5);
        let mut r = Reader::new(&pdu, &budget);
        for _ in 0..4 {
            r.read().unwrap();
        }
        assert_eq!(r.read(), Err(ber_error(DecodeErrorKind::ElementLimit, 56)));
    }

    #[test]
    fn a_failed_read_uses_the_scan_allowance() {
        // The allowance is 4. Each call passes 2 elements, and then finds no end.
        let limits = Limits {
            max_ber_elements: 2,
            max_ber_depth: 2,
            ..Limits::default()
        };
        let budget = Budget::new(&limits);
        let mut r = Reader::new(&[0x30, 0x80, 0x05, 0x00, 0x05, 0x00], &budget);
        let truncated = Err(ber_error(DecodeErrorKind::Truncated, 0));
        assert_eq!(r.read(), truncated);
        assert_eq!(r.read(), truncated);
        assert_eq!(r.read(), Err(ber_error(DecodeErrorKind::ElementLimit, 0)));
        assert_eq!(r.offset(), 0);
    }

    #[test]
    fn primitive_with_indefinite_length_is_invalid() {
        assert_eq!(
            read_all(&[0x04, 0x80, 0x00, 0x00], &Limits::default())
                .unwrap_err()
                .kind,
            DecodeErrorKind::InvalidLength
        );
    }

    #[test]
    fn a_stray_end_of_contents_is_an_invalid_tag() {
        let cases: [(&[u8], usize); 9] = [
            // At the top level.
            (&[0x00, 0x00], 0),
            (&[0x00], 0),
            (&[0x05, 0x00, 0x00, 0x00], 2),
            // In the content of a definite element, which can be in an indefinite one.
            (&[0x30, 0x02, 0x00, 0x00], 2),
            (&[0x30, 0x80, 0x30, 0x02, 0x00, 0x00, 0x00, 0x00], 4),
            // Tag 0 in a different form.
            (&[0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05], 0),
            (&[0x20, 0x00], 0),
            (&[0x30, 0x80, 0x20, 0x00, 0x00, 0x00], 2),
            (&[0x30, 0x80, 0x00, 0x81, 0x00, 0x00, 0x00], 2),
        ];
        for (input, offset) in cases {
            assert_eq!(
                read_all(input, &Limits::default()),
                Err(ber_error(DecodeErrorKind::InvalidTag, offset)),
                "{input:02X?}"
            );
        }
        // The number 0 is reserved in the universal class only.
        assert_eq!(
            read_all(&[0x40, 0x00, 0x80, 0x00, 0xE0, 0x00], &Limits::default()),
            Ok(3)
        );
    }

    #[test]
    fn nested_elements_have_offsets_from_the_top_input() {
        // The lengths at offsets 1 and 10 are not minimal.
        let input = [
            0x30, 0x82, 0x00, 0x03, 0x02, 0x01, 0x05, 0x30, 0x80, 0x04, 0x81, 0x01, 0xAA, 0x00,
            0x00,
        ];
        let offsets: Vec<_> = walk(&input, &Limits::default())
            .unwrap()
            .iter()
            .map(|tlv| (tlv.offset, tlv.content_offset, tlv.content.len()))
            .collect();
        assert_eq!(offsets, [(0, 4, 3), (4, 6, 1), (7, 9, 4), (9, 12, 1)]);
    }

    #[test]
    fn an_error_has_the_offset_of_its_element_in_the_top_input() {
        let cases: [(&[u8], DecodeErrorKind, usize); 6] = [
            // A nested reader finds these errors.
            (
                &[0x30, 0x82, 0x00, 0x04, 0x05, 0x00, 0x04, 0x05],
                DecodeErrorKind::Truncated,
                6,
            ),
            (
                &[0x30, 0x04, 0x30, 0x02, 0x04, 0x80],
                DecodeErrorKind::InvalidLength,
                4,
            ),
            // The scan of the element at offset 2 finds these errors.
            (
                &[0x05, 0x00, 0x30, 0x80, 0x05, 0x00, 0x04, 0x80, 0x00, 0x00],
                DecodeErrorKind::InvalidLength,
                6,
            ),
            (
                &[0x05, 0x00, 0x30, 0x80, 0x05, 0x00, 0x04, 0x05, 0x00, 0x00],
                DecodeErrorKind::Truncated,
                6,
            ),
            // The element at offset 2 has no end.
            (
                &[0x05, 0x00, 0x30, 0x80, 0x05, 0x00],
                DecodeErrorKind::Truncated,
                2,
            ),
            (
                &[0x05, 0x00, 0x30, 0x80, 0x05, 0x00, 0x00],
                DecodeErrorKind::Truncated,
                2,
            ),
        ];
        for (input, kind, offset) in cases {
            assert_eq!(
                read_all(input, &Limits::default()),
                Err(ber_error(kind, offset)),
                "{input:02X?}"
            );
        }
    }

    #[test]
    fn a_reader_stays_at_an_element_that_it_rejects() {
        let budget = Budget::new(&Limits::default());
        let mut r = Reader::new(&[0x05, 0x00, 0x04, 0x05, 0x01], &budget);
        r.read().unwrap();
        let err = ber_error(DecodeErrorKind::Truncated, 2);
        assert_eq!(r.read(), Err(err));
        assert_eq!(r.offset(), 2);
        assert_eq!(r.read(), Err(err));
    }

    #[test]
    fn a_read_with_no_element_left_is_truncated() {
        let limits = Limits {
            max_ber_elements: 1,
            ..Limits::default()
        };
        let budget = Budget::new(&limits);
        let mut r = Reader::new(&[0x05, 0x00], &budget);
        r.read().unwrap();
        assert_eq!(r.read(), Err(ber_error(DecodeErrorKind::Truncated, 2)));
    }

    #[test]
    fn enter_rejects_a_primitive_element() {
        let budget = Budget::new(&Limits::default());
        let mut r = Reader::new(&[0x05, 0x00, 0x04, 0x02, 0x05, 0x00], &budget);
        r.read().unwrap();
        let string = r.read().unwrap();
        assert_eq!(
            r.enter(&string).unwrap_err(),
            ber_error(DecodeErrorKind::InvalidTag, 2)
        );
    }

    #[test]
    fn reads_each_element_of_a_capture_vector() {
        // The CP inside CONNECT starts at offset 24.
        let cp = &CONNECT[24..];
        let elements = walk(cp, &Limits::default()).unwrap();
        assert_eq!(elements.len(), 49);
        for tlv in elements {
            assert_eq!(Tag::decode(&cp[tlv.offset..]).unwrap().0, tlv.tag);
            assert!(cp[tlv.content_offset..].starts_with(tlv.content));
        }
    }

    proptest! {
        #[test]
        fn no_input_makes_the_reader_panic(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let _ = read_all(&bytes, &Limits::default());
        }

        #[test]
        fn each_prefix_of_a_valid_pdu_is_an_error(cut in 0..CONNECT.len()) {
            // The CP inside CONNECT starts at offset 24.
            let cp = &CONNECT[24..];
            prop_assume!(cut < cp.len());
            prop_assert!(read_all(&cp[..cut], &Limits::default()).is_err() || cut == 0);
        }
    }
}
