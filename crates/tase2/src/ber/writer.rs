// SPDX-License-Identifier: GPL-3.0-or-later

//! A writer that fills a buffer from its end (X.690, clause 8.1).

use super::{BitString, Class, Tag};
use crate::error::EncodeError;

/// Writes elements from the end of a buffer toward its start.
///
/// Each protocol layer prepends its header to the octets of the layer above it. In the same way, a
/// caller writes the last field of a structure first, and the tag and the length of the structure
/// after its content.
///
/// A call that returns an error adds no octets: [`len`](Self::len) and
/// [`as_bytes`](Self::as_bytes) give the same result as before the call. The free part of the
/// buffer can change.
///
/// ```
/// use tase2::ber::{Tag, Writer};
///
/// let mut buf = [0; 16];
/// let mut writer = Writer::new(&mut buf);
/// let sequence = writer.mark();
/// writer.octets(Tag::context(1), &[0xAA])?;
/// writer.integer(Tag::context(0), 5)?;
/// writer.wrap(Tag::universal(16).constructed(), sequence)?;
/// assert_eq!(writer.as_bytes(), [0x30, 0x06, 0x80, 0x01, 0x05, 0x81, 0x01, 0xAA]);
/// # Ok::<(), tase2::error::EncodeError>(())
/// ```
#[derive(Debug)]
pub struct Writer<'b> {
    buf: &'b mut [u8],
    /// The count of free octets, which are at the start of `buf`.
    free: usize,
}

/// A position in a [`Writer`]. Use it only with the writer that made it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mark(usize);

impl Mark {
    /// The position in an empty writer. A [`Writer::wrap`] from this mark wraps all octets that the
    /// writer holds.
    pub(crate) const START: Self = Self(0);
}

impl<'b> Writer<'b> {
    /// Makes a writer that can fill the whole buffer.
    #[must_use]
    pub const fn new(buf: &'b mut [u8]) -> Self {
        Self {
            free: buf.len(),
            buf,
        }
    }

    /// Returns the count of octets written.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.buf.len().saturating_sub(self.free)
    }

    /// Returns `true` if no octet is written.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the octets written, in wire order.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(self.free..).unwrap_or_default()
    }

    /// Writes the octets in front of the octets that are already written.
    ///
    /// # Errors
    ///
    /// [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    pub fn prepend(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        let start = self
            .free
            .checked_sub(bytes.len())
            .ok_or(EncodeError::BufferFull)?;
        let space = self
            .buf
            .get_mut(start..self.free)
            .ok_or(EncodeError::BufferFull)?;
        for (target, &octet) in space.iter_mut().zip(bytes) {
            *target = octet;
        }
        self.free = start;
        Ok(())
    }

    /// Returns the current position, for a later call of [`wrap`](Self::wrap).
    #[must_use]
    pub const fn mark(&self) -> Mark {
        Mark(self.len())
    }

    /// Wraps the octets that were written after `mark` in an element. It prepends the shortest
    /// definite length, then the tag.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::InvalidMark`] if the mark is larger than [`len`](Self::len).
    /// - [`EncodeError::InvalidValue`] for the universal tag 0. BER reserves it for the
    ///   end-of-contents octets, and [`Reader::read`](super::Reader::read) rejects it.
    /// - [`EncodeError::ValueTooLarge`] if the content has more than `u32::MAX` octets.
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    pub fn wrap(&mut self, tag: Tag, mark: Mark) -> Result<(), EncodeError> {
        let len = self
            .len()
            .checked_sub(mark.0)
            .ok_or(EncodeError::InvalidMark)?;
        self.all_or_none(|w| {
            w.length(len)?;
            w.tag(tag)
        })
    }

    /// Writes an integer element in its shortest form, which has 1 to 8 content octets.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::InvalidValue`] for the universal tag 0, as for [`wrap`](Self::wrap).
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    pub fn integer(&mut self, tag: Tag, value: i64) -> Result<(), EncodeError> {
        let octets = value.to_be_bytes();
        let mut content = octets.as_slice();
        // The first octet is redundant if it only repeats the sign bit of the second one.
        while let [0x00, 0x00..=0x7F, ..] | [0xFF, 0x80..=0xFF, ..] = content {
            content = content.get(1..).unwrap_or_default();
        }
        self.octets(tag, content)
    }

    /// Writes an integer element that cannot be negative, in its shortest form, which has 1 to 9
    /// content octets.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::InvalidValue`] for the universal tag 0, as for [`wrap`](Self::wrap).
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    pub fn unsigned(&mut self, tag: Tag, value: u64) -> Result<(), EncodeError> {
        if let Ok(value) = i64::try_from(value) {
            return self.integer(tag, value);
        }
        self.element(tag, |w| {
            w.prepend(&value.to_be_bytes())?;
            // The top bit of the value is set. Without this octet, the value is negative.
            w.prepend(&[0x00])
        })
    }

    /// Writes a boolean element. The content is `FF` for `true`, and `00` for `false`.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::InvalidValue`] for the universal tag 0, as for [`wrap`](Self::wrap).
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    pub fn boolean(&mut self, tag: Tag, value: bool) -> Result<(), EncodeError> {
        self.octets(tag, &[if value { 0xFF } else { 0x00 }])
    }

    /// Writes a null element, which has no content.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::InvalidValue`] for the universal tag 0, as for [`wrap`](Self::wrap).
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    pub fn null(&mut self, tag: Tag) -> Result<(), EncodeError> {
        self.octets(tag, &[])
    }

    /// Writes a bit string element in the primitive form.
    ///
    /// The function does not examine the count of unused bits, and [`BitString::from_content`] can
    /// reject it.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::InvalidValue`] for the universal tag 0, as for [`wrap`](Self::wrap).
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    /// - [`EncodeError::ValueTooLarge`] if the content has more than `u32::MAX` octets.
    pub fn bit_string(&mut self, tag: Tag, value: &BitString<'_>) -> Result<(), EncodeError> {
        self.element(tag, |w| {
            w.prepend(value.bytes)?;
            w.prepend(&[value.unused_bits])
        })
    }

    /// Writes an element with this content.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::InvalidValue`] for the universal tag 0, as for [`wrap`](Self::wrap).
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    /// - [`EncodeError::ValueTooLarge`] if the content has more than `u32::MAX` octets.
    pub fn octets(&mut self, tag: Tag, value: &[u8]) -> Result<(), EncodeError> {
        self.element(tag, |w| w.prepend(value))
    }

    /// Writes an object identifier element from its arcs, which start at the root.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::InvalidValue`] if there are fewer than two arcs, if the first arc is more
    ///   than 2, or if the second arc is more than 39 and the first arc is 0 or 1. It is also the
    ///   error for the universal tag 0, as for [`wrap`](Self::wrap).
    /// - [`EncodeError::ValueTooLarge`] if the value that the first two arcs share does not fit in
    ///   a `u64`. The value is 40 times the first arc, plus the second arc.
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    pub fn oid(&mut self, tag: Tag, arcs: &[u64]) -> Result<(), EncodeError> {
        let &[root, second, ref rest @ ..] = arcs else {
            return Err(EncodeError::InvalidValue);
        };
        if root > 2 || (root < 2 && second > 39) {
            return Err(EncodeError::InvalidValue);
        }
        let first_two = root
            .checked_mul(40)
            .and_then(|value| value.checked_add(second))
            .ok_or(EncodeError::ValueTooLarge)?;
        self.element(tag, |w| {
            for &arc in rest.iter().rev() {
                w.base_128(arc)?;
            }
            w.base_128(first_two)
        })
    }

    /// Writes an element. `content` writes its content.
    fn element(
        &mut self,
        tag: Tag,
        content: impl FnOnce(&mut Self) -> Result<(), EncodeError>,
    ) -> Result<(), EncodeError> {
        self.all_or_none(|w| {
            let mark = w.mark();
            content(w)?;
            w.wrap(tag, mark)
        })
    }

    /// Runs a series of writes. If one of them fails, it also discards the octets of the others.
    ///
    /// A [`Mark`] that the closure takes must not leave a closure that fails.
    pub(crate) fn all_or_none(
        &mut self,
        writes: impl FnOnce(&mut Self) -> Result<(), EncodeError>,
    ) -> Result<(), EncodeError> {
        let free = self.free;
        let result = writes(self);
        if result.is_err() {
            self.free = free;
        }
        result
    }

    /// Writes a definite length in its shortest form.
    ///
    /// The largest length is `u32::MAX`, because `Length::decode` accepts no larger one.
    fn length(&mut self, len: usize) -> Result<(), EncodeError> {
        let len = u32::try_from(len).map_err(|_| EncodeError::ValueTooLarge)?;
        match len.to_be_bytes() {
            [0, 0, 0, a @ 0..=0x7F] => self.prepend(&[a]),
            [0, 0, 0, a] => self.prepend(&[0x81, a]),
            [0, 0, a, b] => self.prepend(&[0x82, a, b]),
            [0, a, b, c] => self.prepend(&[0x83, a, b, c]),
            [a, b, c, d] => self.prepend(&[0x84, a, b, c, d]),
        }
    }

    /// Writes the identifier octets. After an error, a part of a long form can remain.
    fn tag(&mut self, tag: Tag) -> Result<(), EncodeError> {
        if tag.class == Class::Universal && tag.number == 0 {
            return Err(EncodeError::InvalidValue);
        }
        let class = match tag.class {
            Class::Universal => 0x00,
            Class::Application => 0x40,
            Class::Context => 0x80,
            Class::Private => 0xC0,
        };
        let form = if tag.constructed { 0x20 } else { 0x00 };
        if let Ok(number @ 0..=0x1E) = u8::try_from(tag.number) {
            return self.prepend(&[class | form | number]);
        }
        self.base_128(u64::from(tag.number))?;
        self.prepend(&[class | form | 0x1F])
    }

    /// Writes a number in groups of seven bits. Each octet except the last one has its top bit set.
    /// After an error, a part of the number can remain.
    fn base_128(&mut self, number: u64) -> Result<(), EncodeError> {
        let mut rest = number;
        let mut more = 0x00;
        loop {
            let [.., low] = rest.to_be_bytes();
            self.prepend(&[low & 0x7F | more])?;
            rest >>= 7;
            if rest == 0 {
                return Ok(());
            }
            more = 0x80;
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::*;
    use crate::ber::{Budget, Oid, Reader, decode_integer, decode_unsigned};
    use crate::error::{DecodeError, DecodeErrorKind, Layer};
    use crate::limits::Limits;

    const INTEGER: Tag = Tag::universal(2);
    const OBJECT_IDENTIFIER: Tag = Tag::universal(6);
    const SEQUENCE: Tag = Tag::universal(16).constructed();

    /// Eleven bits.
    const BITS: BitString<'_> = BitString {
        unused_bits: 5,
        bytes: &[0xFB, 0x00],
    };

    /// Returns the octets that a call writes to an empty writer.
    fn written(
        call: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>,
    ) -> Result<Vec<u8>, EncodeError> {
        let mut buf = [0xEE; 128];
        let mut w = Writer::new(&mut buf);
        call(&mut w)?;
        Ok(w.as_bytes().to_vec())
    }

    #[test]
    fn wraps_with_the_shortest_length() {
        for (len, header) in [
            (0usize, vec![0x30, 0x00]),
            (127, vec![0x30, 0x7F]),
            (128, vec![0x30, 0x81, 0x80]),
            (256, vec![0x30, 0x82, 0x01, 0x00]),
        ] {
            let mut buf = vec![0u8; len + 8];
            let mut w = Writer::new(&mut buf);
            let mark = w.mark();
            w.prepend(&vec![0xAA; len]).unwrap();
            w.wrap(Tag::universal(16).constructed(), mark).unwrap();
            assert_eq!(&w.as_bytes()[..header.len()], &header[..]);
            assert_eq!(w.len(), header.len() + len);
        }
    }

    #[test]
    fn writes_the_values_of_the_handshake() {
        let mut buf = [0u8; 32];
        let mut w = Writer::new(&mut buf);
        w.oid(Tag::universal(6), &[1, 0, 9506, 2, 3]).unwrap();
        assert_eq!(w.as_bytes(), &[0x06, 0x05, 0x28, 0xCA, 0x22, 0x02, 0x03]);
        let mut w = Writer::new(&mut buf);
        w.integer(Tag::context(0), 32_000).unwrap();
        assert_eq!(w.as_bytes(), &[0x80, 0x02, 0x7D, 0x00]);
        let mut w = Writer::new(&mut buf);
        w.integer(Tag::universal(2), 128).unwrap();
        assert_eq!(w.as_bytes(), &[0x02, 0x02, 0x00, 0x80]);
    }

    #[test]
    fn a_full_buffer_is_an_error() {
        let mut buf = [0u8; 2];
        let mut w = Writer::new(&mut buf);
        assert_eq!(w.prepend(&[1, 2, 3]), Err(EncodeError::BufferFull));
        assert!(w.is_empty());
    }

    #[test]
    fn prepend_can_fill_the_buffer_exactly() {
        let mut buf = [0; 3];
        let mut w = Writer::new(&mut buf);
        w.prepend(&[3]).unwrap();
        w.prepend(&[1, 2]).unwrap();
        assert_eq!((w.as_bytes(), w.len()), (&[1, 2, 3][..], 3));
        assert_eq!(w.prepend(&[0]), Err(EncodeError::BufferFull));

        let mut empty = Writer::new(&mut []);
        assert_eq!(empty.prepend(&[]), Ok(()));
        assert_eq!(empty.prepend(&[0]), Err(EncodeError::BufferFull));
        assert_eq!((empty.as_bytes(), empty.len()), (&[][..], 0));
    }

    #[test]
    fn each_tag_decodes_to_the_same_tag() {
        let classes = [
            Class::Universal,
            Class::Application,
            Class::Context,
            Class::Private,
        ];
        let numbers = [0, 30, 31, 127, 128, 16_383, 16_384, u32::MAX];
        for class in classes {
            for number in numbers {
                if (class, number) == (Class::Universal, 0) {
                    continue;
                }
                for constructed in [false, true] {
                    let tag = Tag {
                        class,
                        constructed,
                        number,
                    };
                    let bytes = written(|w| w.octets(tag, &[])).unwrap();
                    assert_eq!(Tag::decode(&bytes), Ok((tag, tag.encoded_len())));
                    assert_eq!(bytes[tag.encoded_len()..], [0x00], "{tag:?}");
                }
            }
        }
    }

    #[test]
    fn the_universal_tag_0_is_not_permitted() {
        type Call = fn(&mut Writer<'_>, Tag) -> Result<(), EncodeError>;
        let calls: [Call; 9] = [
            |w, tag| w.octets(tag, &[]),
            |w, tag| w.octets(tag, &[1, 2]),
            |w, tag| w.integer(tag, 5),
            |w, tag| w.oid(tag, &[1, 0]),
            |w, tag| w.wrap(tag, Mark(1)),
            |w, tag| w.boolean(tag, true),
            |w, tag| w.null(tag),
            |w, tag| w.unsigned(tag, 5),
            |w, tag| w.bit_string(tag, &BITS),
        ];
        let tag = Tag::universal(0);
        for (index, call) in calls.into_iter().enumerate() {
            for tag in [tag, tag.constructed()] {
                let mut buf = [0; 16];
                let mut w = Writer::new(&mut buf);
                w.prepend(&[0xAA, 0xBB]).unwrap();
                assert_eq!(call(&mut w, tag), Err(EncodeError::InvalidValue), "{index}");
                assert_eq!(w.as_bytes(), [0xAA, 0xBB]);
            }
            // The number 0 of each other class is permitted.
            let others = [Class::Application, Class::Context, Class::Private];
            for tag in others.map(|class| Tag { class, ..tag }) {
                assert!(written(|w| w.prepend(&[0xAA]).and_then(|()| call(w, tag))).is_ok());
            }
        }
    }

    #[test]
    fn writes_each_length_in_its_shortest_form() {
        let cases: [(usize, &[u8]); 10] = [
            (0, &[0x00]),
            (127, &[0x7F]),
            (128, &[0x81, 0x80]),
            (255, &[0x81, 0xFF]),
            (256, &[0x82, 0x01, 0x00]),
            (65_535, &[0x82, 0xFF, 0xFF]),
            (65_536, &[0x83, 0x01, 0x00, 0x00]),
            (0xFF_FFFF, &[0x83, 0xFF, 0xFF, 0xFF]),
            (0x100_0000, &[0x84, 0x01, 0x00, 0x00, 0x00]),
            (0xFFFF_FFFF, &[0x84, 0xFF, 0xFF, 0xFF, 0xFF]),
        ];
        for (len, octets) in cases {
            assert_eq!(written(|w| w.length(len)).unwrap(), octets, "{len}");
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_length_that_the_reader_rejects_is_too_large() {
        for len in [0x1_0000_0000, usize::MAX] {
            assert_eq!(
                written(|w| w.length(len)),
                Err(EncodeError::ValueTooLarge),
                "{len}"
            );
        }
    }

    #[test]
    fn writes_each_integer_in_its_shortest_form() {
        let cases: [(i64, &[u8]); 8] = [
            (0, &[0x02, 0x01, 0x00]),
            (127, &[0x02, 0x01, 0x7F]),
            (128, &[0x02, 0x02, 0x00, 0x80]),
            (-1, &[0x02, 0x01, 0xFF]),
            (-128, &[0x02, 0x01, 0x80]),
            (-129, &[0x02, 0x02, 0xFF, 0x7F]),
            (i64::MIN, &[0x02, 0x08, 0x80, 0, 0, 0, 0, 0, 0, 0]),
            (
                i64::MAX,
                &[0x02, 0x08, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            ),
        ];
        for (value, octets) in cases {
            assert_eq!(
                written(|w| w.integer(INTEGER, value)).unwrap(),
                octets,
                "{value}"
            );
        }
    }

    #[test]
    fn writes_a_boolean_a_null_an_unsigned_and_a_bit_string() {
        type Call = fn(&mut Writer<'_>) -> Result<(), EncodeError>;
        let cases: [(Call, &[u8]); 12] = [
            (|w| w.boolean(Tag::context(0), true), &[0x80, 0x01, 0xFF]),
            (|w| w.boolean(Tag::context(0), false), &[0x80, 0x01, 0x00]),
            (|w| w.null(Tag::context(2)), &[0x82, 0x00]),
            (|w| w.unsigned(Tag::context(6), 0), &[0x86, 0x01, 0x00]),
            (|w| w.unsigned(Tag::context(6), 127), &[0x86, 0x01, 0x7F]),
            (
                |w| w.unsigned(Tag::context(6), 255),
                &[0x86, 0x02, 0x00, 0xFF],
            ),
            (
                |w| w.unsigned(Tag::context(6), 256),
                &[0x86, 0x02, 0x01, 0x00],
            ),
            (
                |w| w.unsigned(Tag::context(6), i64::MAX.unsigned_abs()),
                &[0x86, 0x08, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            ),
            (
                |w| w.unsigned(Tag::context(6), 1 << 63),
                &[0x86, 0x09, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0],
            ),
            (
                |w| w.unsigned(Tag::context(6), u64::MAX),
                &[
                    0x86, 0x09, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                ],
            ),
            (
                |w| w.bit_string(Tag::context(1), &BITS),
                &[0x81, 0x03, 0x05, 0xFB, 0x00],
            ),
            // The writer does not examine the count of unused bits.
            (
                |w| {
                    let bits = BitString {
                        unused_bits: 9,
                        bytes: &[],
                    };
                    w.bit_string(Tag::context(1), &bits)
                },
                &[0x81, 0x01, 0x09],
            ),
        ];
        for (index, (call, octets)) in cases.into_iter().enumerate() {
            assert_eq!(written(call).unwrap(), octets, "{index}");
        }
    }

    #[test]
    fn writes_the_first_two_arcs_as_one_value() {
        let cases: [(&[u64], &[u8]); 6] = [
            (&[0, 0], &[0x06, 0x01, 0x00]),
            (&[0, 39], &[0x06, 0x01, 0x27]),
            (&[1, 39], &[0x06, 0x01, 0x4F]),
            (&[2, 40], &[0x06, 0x01, 0x78]),
            (&[2, 999], &[0x06, 0x02, 0x88, 0x37]),
            (
                &[2, u64::MAX - 80],
                &[
                    0x06, 0x0A, 0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
                ],
            ),
        ];
        for (arcs, octets) in cases {
            assert_eq!(
                written(|w| w.oid(OBJECT_IDENTIFIER, arcs)).unwrap(),
                octets,
                "{arcs:?}"
            );
        }
    }

    #[test]
    fn rejects_arcs_that_are_not_an_object_identifier() {
        let cases: [(&[u64], EncodeError); 8] = [
            (&[], EncodeError::InvalidValue),
            (&[1], EncodeError::InvalidValue),
            (&[3, 0], EncodeError::InvalidValue),
            (&[u64::MAX, u64::MAX], EncodeError::InvalidValue),
            (&[0, 40], EncodeError::InvalidValue),
            (&[1, 40], EncodeError::InvalidValue),
            (&[2, u64::MAX - 79], EncodeError::ValueTooLarge),
            (&[2, u64::MAX], EncodeError::ValueTooLarge),
        ];
        for (arcs, error) in cases {
            assert_eq!(
                written(|w| w.oid(OBJECT_IDENTIFIER, arcs)),
                Err(error),
                "{arcs:?}"
            );
        }
    }

    #[test]
    fn a_call_that_does_not_fit_writes_nothing() {
        type Call = fn(&mut Writer<'_>) -> Result<(), EncodeError>;
        const LONG_TAG: Tag = Tag::context(128);
        // Each row has the count of octets that the call writes. With one octet less, there is
        // space for the length, but not for the tag.
        let calls: [(usize, Call); 17] = [
            (2, |w| w.wrap(SEQUENCE, Mark(0))),
            (4, |w| w.wrap(LONG_TAG, Mark(2))),
            (4, |w| w.integer(INTEGER, 128)),
            (6, |w| w.integer(LONG_TAG, 128)),
            (5, |w| w.octets(Tag::universal(4), &[1, 2, 3])),
            (7, |w| w.octets(LONG_TAG, &[1, 2, 3])),
            (5, |w| w.oid(OBJECT_IDENTIFIER, &[2, 999, 3])),
            (7, |w| w.oid(LONG_TAG, &[2, 999, 3])),
            (2, |w| w.prepend(&[1, 2])),
            (3, |w| w.boolean(Tag::context(0), true)),
            (5, |w| w.boolean(LONG_TAG, true)),
            (2, |w| w.null(Tag::context(0))),
            (4, |w| w.null(LONG_TAG)),
            (4, |w| w.unsigned(Tag::context(0), 255)),
            (13, |w| w.unsigned(LONG_TAG, u64::MAX)),
            (5, |w| w.bit_string(Tag::context(0), &BITS)),
            (7, |w| w.bit_string(LONG_TAG, &BITS)),
        ];
        let before = [0xAA, 0xBB];
        for (index, (size, call)) in calls.into_iter().enumerate() {
            for free in 0..=size {
                let mut buf = vec![0; before.len().checked_add(free).unwrap()];
                let mut w = Writer::new(&mut buf);
                w.prepend(&before).unwrap();
                let result = call(&mut w);
                if free < size {
                    assert_eq!(result, Err(EncodeError::BufferFull), "{index}, {free}");
                    assert_eq!((w.as_bytes(), w.len()), (&before[..], 2));
                    w.prepend(&vec![0xCC; free]).unwrap();
                } else {
                    assert_eq!(result, Ok(()), "{index}, {free}");
                }
                assert!(w.as_bytes().ends_with(&before));
                assert_eq!(w.prepend(&[0]), Err(EncodeError::BufferFull));
            }
        }
    }

    #[test]
    fn nested_marks_wrap_their_own_octets() {
        let bytes = written(|w| {
            w.prepend(&[0x05, 0x00])?;
            let outer = w.mark();
            w.integer(INTEGER, 7)?;
            let inner = w.mark();
            w.octets(Tag::context(1), b"b")?;
            w.octets(Tag::context(0), b"a")?;
            w.wrap(Tag::context(2).constructed(), inner)?;
            w.wrap(SEQUENCE, outer)
        });
        assert_eq!(
            bytes.unwrap(),
            [
                0x30, 0x0B, 0xA2, 0x06, 0x80, 0x01, b'a', 0x81, 0x01, b'b', 0x02, 0x01, 0x07, 0x05,
                0x00,
            ]
        );
    }

    #[test]
    fn a_mark_above_the_written_octets_is_invalid() {
        let mut other = [0; 4];
        let mut other = Writer::new(&mut other);
        other.prepend(&[1, 2, 3]).unwrap();

        let mut buf = [0; 16];
        let mut w = Writer::new(&mut buf);
        w.prepend(&[1, 2]).unwrap();
        for mark in [other.mark(), Mark(usize::MAX)] {
            assert_eq!(w.wrap(SEQUENCE, mark), Err(EncodeError::InvalidMark));
            assert_eq!(w.as_bytes(), [1, 2]);
        }
        w.wrap(SEQUENCE, Mark(2)).unwrap();
        assert_eq!(w.as_bytes(), [0x30, 0x00, 1, 2]);
    }

    #[test]
    fn the_start_mark_wraps_all_octets_of_the_writer() {
        assert_eq!(Writer::new(&mut []).mark(), Mark::START);
        let bytes = written(|w| {
            w.prepend(&[3])?;
            w.prepend(&[1, 2])?;
            w.wrap(SEQUENCE, Mark::START)?;
            w.wrap(SEQUENCE, Mark::START)
        });
        assert_eq!(bytes.unwrap(), [0x30, 0x05, 0x30, 0x03, 1, 2, 3]);
    }

    /// An element with its tag. The form of the tag agrees with the content.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Tree {
        tag: Tag,
        content: Content,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Content {
        Primitive(Vec<u8>),
        Constructed(Vec<Tree>),
    }

    fn encode_tree(tree: &Tree, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let mark = w.mark();
        match &tree.content {
            Content::Primitive(octets) => w.prepend(octets)?,
            Content::Constructed(children) => {
                for child in children.iter().rev() {
                    encode_tree(child, w)?;
                }
            }
        }
        w.wrap(tree.tag, mark)
    }

    fn decode_tree(input: &[u8]) -> Result<Tree, DecodeError> {
        let budget = Budget::new(&Limits::default());
        let mut reader = Reader::new(input, &budget);
        let tree = decode_next(&mut reader)?;
        if !reader.is_empty() {
            return Err(DecodeError {
                kind: DecodeErrorKind::InvalidLength,
                layer: Layer::Ber,
                offset: reader.offset(),
            });
        }
        Ok(tree)
    }

    fn decode_next(reader: &mut Reader<'_, '_>) -> Result<Tree, DecodeError> {
        let tlv = reader.read()?;
        let content = if tlv.tag.constructed {
            let mut nested = reader.enter(&tlv)?;
            let mut children = Vec::new();
            while !nested.is_empty() {
                children.push(decode_next(&mut nested)?);
            }
            Content::Constructed(children)
        } else {
            Content::Primitive(tlv.content.to_vec())
        };
        Ok(Tree {
            tag: tlv.tag,
            content,
        })
    }

    fn arb_tag() -> impl Strategy<Value = Tag> {
        let class = prop_oneof![
            Just(Class::Universal),
            Just(Class::Application),
            Just(Class::Context),
            Just(Class::Private),
        ];
        let number = prop_oneof![0_u32..31, 31_u32..200, any::<u32>()];
        (class, any::<bool>(), number).prop_map(|(class, constructed, number)| Tag {
            class,
            constructed,
            number,
        })
    }

    /// A tree with at most `depth` levels of constructed elements around a primitive element.
    ///
    /// An element has at most two nested elements, so a tree of depth 4 has at most 16 primitive
    /// elements and always fits in 8,192 octets.
    fn arb_tree(depth: u32) -> impl Strategy<Value = Tree> {
        // The reader rejects the universal tag 0, which is reserved for the end-of-contents octets.
        let tag = || {
            arb_tag().prop_filter("the tag is reserved", |tag| {
                (tag.class, tag.number) != (Class::Universal, 0)
            })
        };
        let tree = |tag, content| Tree {
            tag: Tag {
                constructed: matches!(content, Content::Constructed(_)),
                ..tag
            },
            content,
        };
        let octets = prop_oneof![vec(any::<u8>(), 0..4), vec(any::<u8>(), 128..300)];
        let primitive =
            (tag(), octets).prop_map(move |(tag, octets)| tree(tag, Content::Primitive(octets)));
        primitive.prop_recursive(depth, 32, 2, move |child| {
            (tag(), vec(child, 0..=2))
                .prop_map(move |(tag, children)| tree(tag, Content::Constructed(children)))
        })
    }

    /// An integer of any width. Most values of `any::<i64>()` need 8 octets.
    fn arb_i64() -> impl Strategy<Value = i64> {
        (any::<i64>(), 0_u32..64).prop_map(|(value, shift)| value.wrapping_shr(shift))
    }

    /// An arc of any width.
    fn arb_arc() -> impl Strategy<Value = u64> {
        (any::<u64>(), 0_u32..64).prop_map(|(value, shift)| value.wrapping_shr(shift))
    }

    /// The arcs of a valid object identifier.
    fn arb_arcs() -> impl Strategy<Value = Vec<u64>> {
        let first_two = prop_oneof![
            (0_u64..2, 0_u64..40),
            (Just(2), arb_arc().prop_map(|arc| arc.min(u64::MAX - 80))),
        ];
        (first_two, vec(arb_arc(), 0..6))
            .prop_map(|((root, second), rest)| [vec![root, second], rest].concat())
    }

    #[derive(Debug, Clone)]
    enum Call {
        Prepend(Vec<u8>),
        /// The number is the value in the mark. It can be stale or above `len()`.
        Wrap(Tag, usize),
        Integer(Tag, i64),
        Octets(Tag, Vec<u8>),
        Oid(Tag, Vec<u64>),
        Boolean(Tag, bool),
        Null(Tag),
        Unsigned(Tag, u64),
        BitString(Tag, u8, Vec<u8>),
    }

    fn arb_call() -> impl Strategy<Value = Call> {
        let octets = || vec(any::<u8>(), 0..12);
        let mark = prop_oneof![4 => 0_usize..80, 1 => any::<usize>()];
        // Many of these arcs are not valid.
        let arcs = vec(prop_oneof![0_u64..4, 38_u64..42, arb_arc()], 0..5);
        prop_oneof![
            octets().prop_map(Call::Prepend),
            (arb_tag(), mark).prop_map(|(tag, mark)| Call::Wrap(tag, mark)),
            (arb_tag(), arb_i64()).prop_map(|(tag, value)| Call::Integer(tag, value)),
            (arb_tag(), octets()).prop_map(|(tag, value)| Call::Octets(tag, value)),
            (arb_tag(), arcs).prop_map(|(tag, arcs)| Call::Oid(tag, arcs)),
            (arb_tag(), any::<bool>()).prop_map(|(tag, value)| Call::Boolean(tag, value)),
            arb_tag().prop_map(Call::Null),
            (arb_tag(), arb_arc()).prop_map(|(tag, value)| Call::Unsigned(tag, value)),
            (arb_tag(), any::<u8>(), octets())
                .prop_map(|(tag, unused_bits, bytes)| Call::BitString(tag, unused_bits, bytes)),
        ]
    }

    /// Reads the one element of the input.
    fn content_of(input: &[u8]) -> &[u8] {
        let budget = Budget::new(&Limits::default());
        let mut reader = Reader::new(input, &budget);
        let tlv = reader.read().unwrap();
        assert!(reader.is_empty());
        tlv.content
    }

    proptest! {
        #[test]
        fn an_encoded_tree_decodes_to_the_same_tree(tree in arb_tree(4)) {
            let mut buf = vec![0u8; 8192];
            let mut w = Writer::new(&mut buf);
            encode_tree(&tree, &mut w).unwrap();
            prop_assert_eq!(decode_tree(w.as_bytes()).unwrap(), tree);
        }

        #[test]
        fn an_integer_decodes_to_the_same_value_and_has_no_shorter_form(value in arb_i64()) {
            let bytes = written(|w| w.integer(INTEGER, value)).unwrap();
            let content = content_of(&bytes);
            prop_assert_eq!(decode_integer(content), Ok(value));
            // In two's complement, a shorter form is always the end of a longer one.
            prop_assert_ne!(decode_integer(&content[1..]), Ok(value));
        }

        #[test]
        fn an_unsigned_integer_decodes_to_the_same_value_and_has_no_shorter_form(
            value in arb_arc(),
        ) {
            let bytes = written(|w| w.unsigned(INTEGER, value)).unwrap();
            let content = content_of(&bytes);
            prop_assert_eq!(decode_unsigned(content), Ok(value));
            prop_assert_ne!(decode_unsigned(&content[1..]), Ok(value));
        }

        #[test]
        fn an_object_identifier_decodes_to_the_same_arcs(arcs in arb_arcs()) {
            let bytes = written(|w| w.oid(OBJECT_IDENTIFIER, &arcs)).unwrap();
            let oid = Oid::from_content(content_of(&bytes)).unwrap();
            prop_assert_eq!(oid.arcs().collect::<Vec<_>>(), arcs);
        }

        #[test]
        fn no_call_sequence_makes_the_writer_panic(
            size in 0_usize..64,
            calls in vec(arb_call(), 0..32),
        ) {
            let mut buf = vec![0; size];
            let mut w = Writer::new(&mut buf);
            for call in calls {
                let before = w.as_bytes().to_vec();
                let result = match &call {
                    Call::Prepend(octets) => w.prepend(octets),
                    Call::Wrap(tag, mark) => w.wrap(*tag, Mark(*mark)),
                    Call::Integer(tag, value) => w.integer(*tag, *value),
                    Call::Octets(tag, value) => w.octets(*tag, value),
                    Call::Oid(tag, arcs) => w.oid(*tag, arcs),
                    Call::Boolean(tag, value) => w.boolean(*tag, *value),
                    Call::Null(tag) => w.null(*tag),
                    Call::Unsigned(tag, value) => w.unsigned(*tag, *value),
                    Call::BitString(tag, unused_bits, bytes) => {
                        w.bit_string(*tag, &BitString { unused_bits: *unused_bits, bytes })
                    }
                };
                prop_assert!(w.len() <= size);
                prop_assert_eq!(w.as_bytes().len(), w.len());
                prop_assert_eq!(w.as_bytes().is_empty(), w.is_empty());
                prop_assert!(w.as_bytes().ends_with(&before));
                prop_assert!(result.is_ok() || w.len() == before.len(), "{:?}", call);
            }
        }
    }
}
