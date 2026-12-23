// SPDX-License-Identifier: GPL-3.0-or-later

//! A reader for the fields of a sequence or a set, which the decoders of the layers share.

use super::{Class, Reader, Tag, Tlv};
use crate::dialect::{DecodeCtx, Deviation};
use crate::error::{DecodeError, DecodeErrorKind, Layer};

/// What a decoder does with a field that the layout does not name.
#[derive(Clone, Copy)]
pub(crate) enum Unknown {
    /// Skips the field and reports nothing.
    Ignore,
    /// Handles the field as the deviation [`Deviation::UnknownField`].
    Tolerate,
}

/// The fields of a sequence or a set. Each one has a different tag.
pub(crate) struct Layout<const N: usize> {
    /// The layer of the errors and the deviations.
    pub(crate) layer: Layer,
    /// The fields that the decoder reads, in the order of the definition.
    pub(crate) read: [Tag; N],
    /// The numbers of the context tags that the definition has and the decoder skips, in the order
    /// of the definition. Such a field comes after each context tag of `read` with a lower number.
    pub(crate) skip: &'static [u32],
    /// Is `false` for a SET, whose fields have no order.
    pub(crate) ordered: bool,
    pub(crate) unknown: Unknown,
}

/// The position of a field in the definition: an index of `read`, and an index of `skip` if the
/// decoder skips the field. The first index is then the one of the last `read` field before it.
type Position = (Option<usize>, Option<usize>);

impl<const N: usize> Layout<N> {
    /// Returns the position of a field, or `None` if the layout does not name it.
    fn position(&self, tag: Tag) -> Option<Position> {
        let read = self.read.iter().position(|read| is_same_field(*read, tag));
        if read.is_some() {
            return Some((read, None));
        }
        if tag.class != Class::Context {
            return None;
        }
        let skip = self.skip.iter().position(|&number| number == tag.number)?;
        let is_before = |read: &Tag| read.class == Class::Context && read.number < tag.number;
        Some((self.read.iter().rposition(is_before), Some(skip)))
    }
}

/// Returns `true` if the tags differ at most in their form.
fn is_same_field(a: Tag, b: Tag) -> bool {
    (a.class, a.number) == (b.class, b.number)
}

/// Reads all fields of a sequence or a set. Returns the ones of `layout.read`, in the same order.
///
/// # Errors
///
/// - [`DecodeErrorKind::InvalidTag`] if a field of `layout.read` has the other form.
/// - [`DecodeErrorKind::InvalidValue`] at the second one if a field of `layout.read` occurs two
///   times.
/// - [`DecodeErrorKind::Rejected`] in the strict mode, for [`Deviation::UnknownField`] and
///   [`Deviation::FieldOrder`]. A field that comes after an equal one is also in the wrong order.
/// - Each error of [`Reader::read`].
pub(crate) fn read_fields<'a, const N: usize>(
    reader: &mut Reader<'a, '_>,
    layout: &Layout<N>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<[Option<Tlv<'a>>; N], DecodeError> {
    read_fields_with(reader, layout, ctx, |_| Ok(()))
}

/// Does the same as [`read_fields`], and also calls `examine` with each field. The call comes
/// before the rules of the layout, and its error ends the function.
pub(crate) fn read_fields_with<'a, const N: usize>(
    reader: &mut Reader<'a, '_>,
    layout: &Layout<N>,
    ctx: &mut DecodeCtx<'_>,
    examine: fn(&Tlv<'a>) -> Result<(), DecodeError>,
) -> Result<[Option<Tlv<'a>>; N], DecodeError> {
    let layer = layout.layer;
    let mut values = [None; N];
    let mut latest = None;
    while !reader.is_empty() {
        let field = reader.read()?;
        examine(&field)?;
        let (tag, offset) = (field.tag, field.offset);
        let error = |kind| DecodeError {
            kind,
            layer,
            offset,
        };
        let position = layout.position(tag);
        if position.is_none() {
            if matches!(layout.unknown, Unknown::Tolerate) {
                let tag = tag.number;
                ctx.tolerate(Deviation::UnknownField { layer, tag }, layer, offset)?;
            }
            continue;
        }
        let mut slots = layout.read.iter().zip(&mut values);
        let slot = slots.find(|(read, _)| is_same_field(**read, tag));
        if slot.as_ref().is_some_and(|(read, _)| **read != tag) {
            return Err(error(DecodeErrorKind::InvalidTag));
        }
        if layout.ordered && position <= latest {
            ctx.tolerate(Deviation::FieldOrder { layer }, layer, offset)?;
        }
        latest = latest.max(position);
        if let Some((_, value)) = slot
            && value.replace(field).is_some()
        {
            return Err(error(DecodeErrorKind::InvalidValue));
        }
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ber::Budget;
    use crate::dialect::{DeviationSink, Mode};
    use crate::limits::Limits;

    /// The definition has the fields `80`, `81`, `82`, `A4`, `87`, `86`, and `61`, in this order.
    const SEQUENCE: Layout<3> = Layout {
        layer: Layer::Session,
        read: [
            Tag::context(1),
            Tag::context(4).constructed(),
            Tag::application(1).constructed(),
        ],
        skip: &[0, 2, 7, 6],
        ordered: true,
        unknown: Unknown::Tolerate,
    };

    const SET: Layout<3> = Layout {
        ordered: false,
        ..SEQUENCE
    };

    const ORDER: Deviation = Deviation::FieldOrder {
        layer: Layer::Session,
    };

    const MODES: [Mode; 2] = [Mode::Strict, Mode::Tolerant];

    #[derive(Default)]
    struct Seen(Vec<(Deviation, usize)>);

    impl DeviationSink for Seen {
        fn report(&mut self, deviation: Deviation, layer: Layer, offset: usize) {
            assert_eq!(layer, Layer::Session);
            self.0.push((deviation, offset));
        }
    }

    /// The content of each field.
    type Outcome<'a> = Result<[Option<&'a [u8]>; 3], DecodeError>;
    type Examine = for<'a> fn(&Tlv<'a>) -> Result<(), DecodeError>;

    fn read_with<'a>(
        mode: Mode,
        layout: &Layout<3>,
        input: &'a [u8],
        examine: Option<Examine>,
    ) -> (Outcome<'a>, Vec<(Deviation, usize)>) {
        let limits = Limits::default();
        let budget = Budget::new(&limits);
        let mut reader = Reader::new(input, &budget);
        let mut seen = Seen::default();
        let mut ctx = DecodeCtx::new(mode, &limits, &mut seen);
        let fields = match examine {
            Some(examine) => read_fields_with(&mut reader, layout, &mut ctx, examine),
            None => read_fields(&mut reader, layout, &mut ctx),
        };
        let contents = fields.map(|fields| fields.map(|field| field.map(|field| field.content)));
        (contents, seen.0)
    }

    fn wrong(kind: DecodeErrorKind, offset: usize) -> DecodeError {
        DecodeError {
            kind,
            layer: Layer::Session,
            offset,
        }
    }

    /// Asserts that both modes give this result, and that the tolerant mode reports nothing.
    #[track_caller]
    fn assert_both(layout: &Layout<3>, input: &[u8], expected: Outcome<'_>) {
        for mode in MODES {
            let outcome = read_with(mode, layout, input, None);
            assert_eq!(outcome, (expected, vec![]), "{mode:?}, {input:02X?}");
        }
    }

    /// Asserts that the strict mode rejects the first deviation, and that the tolerant mode reports
    /// all of them and gives this result.
    #[track_caller]
    fn assert_deviations(
        layout: &Layout<3>,
        input: &[u8],
        deviations: &[(Deviation, usize)],
        expected: Outcome<'_>,
    ) {
        let (first, offset) = deviations[0];
        let rejected = wrong(DecodeErrorKind::Rejected(first), offset);
        let outcome = read_with(Mode::Strict, layout, input, None);
        assert_eq!(outcome, (Err(rejected), vec![]), "{input:02X?}");
        let outcome = read_with(Mode::Tolerant, layout, input, None);
        assert_eq!(outcome, (expected, deviations.to_vec()), "{input:02X?}");
    }

    #[test]
    fn reads_each_field_and_leaves_an_absent_one_empty() {
        let fields: [&[u8]; 3] = [&[0x81, 1, 0xAA], &[0xA4, 2, 5, 0], &[0x61, 1, 0xBB]];
        for layout in [SEQUENCE, SET] {
            for choice in 0..8_u8 {
                let is_present = |index: usize| choice & (1 << index) != 0;
                let input: Vec<_> = (0..3).filter(|&index| is_present(index)).collect();
                let input = input.iter().map(|&index| fields[index]);
                let input = input.collect::<Vec<_>>().concat();
                // The tag and the length have two octets.
                let expected = [0, 1, 2].map(|index| {
                    let content = &fields[index][2..];
                    is_present(index).then_some(content)
                });
                assert_both(&layout, &input, Ok(expected));
            }
        }
    }

    #[test]
    fn an_unknown_field_follows_the_rule_of_the_layout() {
        // The last four have the number of a field of the layout, but another class.
        for (tag, number) in [
            (0x83, 3),
            (0xBE, 30),
            (0x01, 1),
            (0x04, 4),
            (0x42, 2),
            (0xC1, 1),
        ] {
            // The unknown field is first and between two other fields, so it has no position.
            let unknown = [tag, 0x01, 0xFF];
            let input = [&unknown[..], &[0x81, 1, 0xAA], &unknown, &[0xA4, 0]].concat();
            let expected = Ok([Some(&[0xAA][..]), Some(&[]), None]);
            let deviation = Deviation::UnknownField {
                layer: Layer::Session,
                tag: number,
            };
            for layout in [SEQUENCE, SET] {
                assert_deviations(&layout, &input, &[(deviation, 0), (deviation, 6)], expected);
                let layout = Layout {
                    unknown: Unknown::Ignore,
                    ..layout
                };
                assert_both(&layout, &input, expected);
            }
        }
    }

    #[test]
    fn a_wrong_order_is_a_deviation_only_in_a_sequence() {
        // Each field that comes after a later one is a deviation, not only the first one.
        let input = [0x61, 0, 0x81, 1, 0xAA, 0xA4, 2, 5, 0];
        let expected = Ok([Some(&[0xAA][..]), Some(&[5, 0]), Some(&[])]);
        assert_deviations(&SEQUENCE, &input, &[(ORDER, 2), (ORDER, 5)], expected);
        assert_both(&SET, &input, expected);
    }

    #[test]
    fn a_repeated_field_is_an_error() {
        for input in [
            &[0x81, 1, 0xAA, 0x81, 1, 0xBB][..],
            &[0x81, 1, 0xAA, 0x81, 1, 0xAA, 0xA4, 0],
            &[0xA4, 1, 0xAA, 0xA4, 0],
        ] {
            let expected = Err(wrong(DecodeErrorKind::InvalidValue, 3));
            assert_deviations(&SEQUENCE, input, &[(ORDER, 3)], expected);
            assert_both(&SET, input, expected);
        }
    }

    #[test]
    fn a_skipped_field_has_a_position_and_no_value() {
        // Each field of the definition, in order. A skipped field can have each form.
        let fields: [u8; 7] = [0x80, 0x81, 0xA2, 0xA4, 0x87, 0xA6, 0x61];
        let values = |tags: [u8; 2]| {
            let value = |tag| tags.contains(&tag).then_some(&[][..]);
            Ok([0x81, 0xA4, 0x61].map(value))
        };
        for (index, &later) in fields.iter().enumerate() {
            for &earlier in &fields[..index] {
                let expected = values([earlier, later]);
                assert_both(&SEQUENCE, &[earlier, 0, later, 0], expected);
                let input = [later, 0, earlier, 0];
                assert_deviations(&SEQUENCE, &input, &[(ORDER, 2)], expected);
                assert_both(&SET, &input, expected);
            }
        }
        // A skipped field that occurs two times is only at a wrong position.
        for tag in [0x80, 0xA2, 0x87, 0xA6] {
            let input = [tag, 0, tag, 0];
            assert_deviations(&SEQUENCE, &input, &[(ORDER, 2)], Ok([None; 3]));
            assert_both(&SET, &input, Ok([None; 3]));
        }
    }

    #[test]
    fn a_field_with_the_other_form_is_an_error() {
        for tag in [0xA1, 0x84, 0x41] {
            for unknown in [Unknown::Ignore, Unknown::Tolerate] {
                let layout = Layout {
                    unknown,
                    ..SEQUENCE
                };
                let expected = Err(wrong(DecodeErrorKind::InvalidTag, 2));
                assert_both(&layout, &[0x80, 0, tag, 0], expected);
            }
        }
    }

    #[test]
    fn the_caller_can_examine_each_field_before_the_rules_of_the_layout() {
        let examine: Examine = |field| match field.content {
            [0xEE] => Err(wrong(DecodeErrorKind::InvalidLength, field.offset)),
            _ => Ok(()),
        };
        // An unknown field, a field in the wrong order, and a field with the other form.
        for tag in [0x83, 0x80, 0xA1] {
            let input = [0x81, 0, tag, 1, 0xEE];
            for mode in MODES {
                let outcome = read_with(mode, &SEQUENCE, &input, Some(examine));
                let expected = Err(wrong(DecodeErrorKind::InvalidLength, 2));
                assert_eq!(outcome, (expected, vec![]), "{mode:?}, {tag:02X}");
            }
        }
        let outcome = read_with(Mode::Strict, &SEQUENCE, &[0x81, 1, 0xAA], Some(examine));
        assert_eq!(outcome, (Ok([Some(&[0xAA][..]), None, None]), vec![]));
    }
}
