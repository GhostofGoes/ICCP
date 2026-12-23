// SPDX-License-Identifier: GPL-3.0-or-later

//! The session layer (X.225), with the session PDUs (SPDUs) that an ICCP connection uses.
//!
//! The input of the decoder is one TSDU, which is one message of the transport layer.
//!
//! ```
//! use tase2::ber::Writer;
//! use tase2::dialect::{DecodeCtx, Discard, Mode};
//! use tase2::limits::Limits;
//! use tase2::session::{self, ConnectAccept, Spdu};
//!
//! let mut fields = ConnectAccept::default();
//! fields.protocol_options = Some(0);
//! fields.version = Some(2);
//! fields.user_requirements = Some(0x0002);
//! fields.user_data = &[0xAA];
//! let connect = Spdu::Connect(fields);
//!
//! let mut buf = [0; 32];
//! let mut writer = Writer::new(&mut buf);
//! connect.encode(&mut writer)?;
//! assert_eq!(
//!     writer.as_bytes(),
//!     [0x0D, 0x0F, 0x05, 6, 0x13, 1, 0, 0x16, 1, 2, 0x14, 2, 0, 2, 0xC1, 1, 0xAA],
//! );
//!
//! let (limits, mut sink) = (Limits::default(), Discard);
//! let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
//! assert_eq!(session::decode(writer.as_bytes(), &mut ctx)?, connect);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Evidence
//!
//! The tolerant mode accepts four deviations. Each one has a fact behind it, with a status and the
//! sources in the [evidence register][evidence]:
//!
//! - [`Deviation::SessionLengthNotShortest`]: a length from 0 to 254 has one octet. Status:
//!   Confirmed.
//! - [`Deviation::SessionParameterOrder`]: a real product sends the parameters in the ascending
//!   order of their codes. Status: Confirmed.
//! - [`Deviation::SessionParameterNotPermitted`]: each SPDU has its own list of permitted
//!   parameters. Status: Unverified.
//! - [`Deviation::SessionUserDataOver512`]: the user data of a CONNECT in parameter 193 can exceed
//!   512 octets. No source shows a peer that sends it. Status: Unverified.
//!
//! [evidence]: https://github.com/GhostofGoes/ICCP/blob/main/docs/evidence.md

use core::ops::RangeInclusive;

use crate::ber::Writer;
use crate::dialect::{DecodeCtx, Deviation};
use crate::error::{DecodeError, DecodeErrorKind, EncodeError, Layer};

/// The octets in front of the user information of a data TSDU.
///
/// They are two SPDUs with no parameters: GIVE TOKENS, then DATA TRANSFER. X.225 6.3.7 does not
/// permit a DATA TRANSFER alone in a TSDU.
pub const DATA_HEADER: [u8; 4] = [0x01, 0x00, 0x01, 0x00];

// The identifiers of the SPDUs (X.225 8.3).
const SI_GIVE_TOKENS: u8 = 1;
const SI_NOT_FINISHED: u8 = 8;
const SI_FINISH: u8 = 9;
const SI_DISCONNECT: u8 = 10;
const SI_REFUSE: u8 = 12;
const SI_CONNECT: u8 = 13;
const SI_ACCEPT: u8 = 14;
const SI_ABORT: u8 = 25;
const SI_ABORT_ACCEPT: u8 = 26;

/// The code of the Connect/Accept Item, the group of the protocol options and the version.
const CONNECT_ACCEPT_ITEM: u8 = 5;

/// The first octet of a length with three octets. The other values are a length with one octet.
const LONG_LENGTH: u8 = 255;

/// The largest value of parameter 193 in a CONNECT, in octets (X.225, Table 11).
const MAX_CONNECT_USER_DATA: usize = 512;

/// The codes that X.225 defines in the parameter tables of clause 8.3, for all SPDUs.
const DEFINED_CODES: [u8; 35] = [
    1, 5, 9, 10, 11, 12, 15, 16, 17, 19, 20, 21, 22, 23, 24, 25, 26, 27, 33, 41, 42, 46, 49, 50,
    51, 52, 53, 54, 55, 56, 57, 58, 60, 193, 194,
];

/// The codes that an SPDU or a group permits, with the rule for each one.
type Table = &'static [(u8, Rule)];

/// What the decoder does with a parameter that its table permits.
#[derive(Clone, Copy)]
enum Rule {
    /// The decoder skips the value.
    Skip,
    /// The value holds the parameters of this table. The decoder examines each one.
    Group(Table),
    /// The decoder reads the value.
    Mandatory(Field),
    /// The decoder reads the value. A length of zero means that the parameter is absent.
    Optional(Field),
    /// Like `Optional(UserData)`, but more than [`MAX_CONNECT_USER_DATA`] octets are a deviation.
    ConnectUserData,
}

/// A parameter that the decoder reads, with its code.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Field {
    TransportDisconnect = 17,
    ProtocolOptions = 19,
    UserRequirements = 20,
    Version = 22,
    Reason = 50,
    CallingSsel = 51,
    CalledSsel = 52,
    UserData = 193,
    ExtendedUserData = 194,
}

/// X.225, Table 11.
const CONNECT_PARAMETERS: Table = &[
    (1, Rule::Group(GROUP_1_OF_CONNECT)),
    (5, Rule::Group(GROUP_5)),
    (20, Rule::Optional(Field::UserRequirements)),
    (51, Rule::Optional(Field::CallingSsel)),
    (52, Rule::Optional(Field::CalledSsel)),
    (60, Rule::Skip),
    (193, Rule::ConnectUserData),
    (194, Rule::Optional(Field::ExtendedUserData)),
];

/// X.225, Table 14.
const ACCEPT_PARAMETERS: Table = &[
    (1, Rule::Group(GROUP_1)),
    (5, Rule::Group(GROUP_5)),
    (16, Rule::Skip),
    (20, Rule::Optional(Field::UserRequirements)),
    (25, Rule::Skip),
    (51, Rule::Optional(Field::CallingSsel)),
    (52, Rule::Optional(Field::CalledSsel)),
    (193, Rule::Optional(Field::UserData)),
];

/// The Connection Identifier of a CONNECT (X.225, Table 11).
const GROUP_1_OF_CONNECT: Table = &[(10, Rule::Skip), (11, Rule::Skip), (12, Rule::Skip)];

/// The Connection Identifier of an ACCEPT and a REFUSE (X.225, Tables 14 and 15).
const GROUP_1: Table = &[(9, Rule::Skip), (11, Rule::Skip), (12, Rule::Skip)];

/// The Connect/Accept Item (X.225, Tables 11 and 14).
const GROUP_5: Table = &[
    (19, Rule::Mandatory(Field::ProtocolOptions)),
    (21, Rule::Skip),
    (22, Rule::Mandatory(Field::Version)),
    (23, Rule::Skip),
    (26, Rule::Skip),
    (55, Rule::Skip),
    (56, Rule::Skip),
    (57, Rule::Skip),
    (58, Rule::Skip),
];

/// X.225, Table 15.
const REFUSE_PARAMETERS: Table = &[
    (1, Rule::Group(GROUP_1)),
    (17, Rule::Optional(Field::TransportDisconnect)),
    (20, Rule::Skip),
    (22, Rule::Skip),
    (25, Rule::Skip),
    (50, Rule::Optional(Field::Reason)),
];

/// X.225, Table 16.
const FINISH_PARAMETERS: Table = &[
    (17, Rule::Optional(Field::TransportDisconnect)),
    (25, Rule::Skip),
    (193, Rule::Optional(Field::UserData)),
];

/// X.225, Tables 17 and 18.
const DISCONNECT_PARAMETERS: Table = &[(25, Rule::Skip), (193, Rule::Optional(Field::UserData))];

/// X.225, Table 19.
const ABORT_PARAMETERS: Table = &[
    (17, Rule::Mandatory(Field::TransportDisconnect)),
    (25, Rule::Skip),
    (49, Rule::Skip),
    (193, Rule::Optional(Field::UserData)),
];

/// X.225 8.3.10.2.
const ABORT_ACCEPT_PARAMETERS: Table = &[];

/// An SPDU, the PDU of the session layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Spdu<'a> {
    /// CONNECT (CN), which asks for a connection.
    Connect(ConnectAccept<'a>),
    /// ACCEPT (AC), which accepts a connection.
    Accept(ConnectAccept<'a>),
    /// REFUSE (RF), which refuses a connection.
    Refuse(Refuse<'a>),
    /// FINISH (FN), which asks for the release of a connection.
    Finish(Release<'a>),
    /// DISCONNECT (DN), which agrees to a FINISH.
    Disconnect(Release<'a>),
    /// NOT FINISHED (NF), which refuses a FINISH.
    NotFinished(Release<'a>),
    /// ABORT (AB), which ends a connection at once.
    Abort(Release<'a>),
    /// ABORT ACCEPT (AA), the answer to an ABORT.
    AbortAccept,
    /// The user information of a data TSDU: the octets after [`DATA_HEADER`].
    Data(&'a [u8]),
}

/// The fields of a CONNECT or an ACCEPT.
///
/// The number in each description is the code of the parameter. Bit 1 is the lowest bit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ConnectAccept<'a> {
    /// The protocol options (19). Bit 1 permits extended concatenation.
    pub protocol_options: Option<u8>,
    /// The protocol versions (22): bit 1 for version 1, and bit 2 for version 2.
    pub version: Option<u8>,
    /// The functional units that the user asks for (20), one for each bit. `0x0002` is duplex.
    pub user_requirements: Option<u16>,
    /// The session selector of the caller (51), with 1 to 16 octets.
    pub calling_ssel: Option<&'a [u8]>,
    /// The session selector of the called side (52), with 1 to 16 octets. In an ACCEPT, it is the
    /// selector of the side that responds.
    pub called_ssel: Option<&'a [u8]>,
    /// The user data. It is empty if the PDU has none.
    pub user_data: &'a [u8],
    /// `true` if a CONNECT has parameter 194, and parameter 193 is absent or has a length of zero.
    /// The user data is then the value of parameter 194, which can also have a length of zero.
    pub extended_user_data: bool,
}

/// The fields of a REFUSE.
///
/// The number in each description is the code of the parameter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Refuse<'a> {
    /// The use of the transport connection after this PDU (17). The lowest bit releases the
    /// connection, and so does an absent parameter (X.225 8.3.5.6).
    pub transport_disconnect: Option<u8>,
    /// The code of the reason, which is the first octet of the parameter (50).
    pub reason: Option<u8>,
    /// The octets after the reason in the same parameter (50).
    pub reason_data: &'a [u8],
}

/// The fields of a FINISH, a DISCONNECT, a NOT FINISHED, or an ABORT.
///
/// The number in each description is the code of the parameter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Release<'a> {
    /// The use of the transport connection after this PDU (17). The lowest bit releases the
    /// connection, and so does an absent parameter in a FINISH (X.225 8.3.6.3). In an ABORT, the
    /// other bits give the cause (X.225 8.3.9.3). A DISCONNECT and a NOT FINISHED do not have this
    /// parameter.
    pub transport_disconnect: Option<u8>,
    /// The user data (193). It is empty if the PDU has none.
    pub user_data: &'a [u8],
}

/// Decodes one TSDU, which is one SPDU or a [`DATA_HEADER`] with user information.
///
/// The decoder reads the parameters that have a field in [`ConnectAccept`], [`Refuse`], or
/// [`Release`], and it skips the value of each other one. The rules for the codes, for their order,
/// and for the form of a length apply to each parameter, also inside a group. X.225 8.2.6 tells a
/// receiver to ignore a parameter with a code that X.225 does not define, so such a code is never a
/// deviation.
///
/// A value that the decoder reads must have a permitted length. A length of zero means that the
/// parameter is absent, if the parameter is not mandatory (X.225 8.2.6).
///
/// The decoder does not examine the values, a mandatory parameter that is missing, the largest
/// length of parameter 194, or a rule that depends on the protocol version.
///
/// It does not support a DATA TRANSFER or a GIVE TOKENS with a parameter. Both are an unknown PDU.
/// The segments of the session layer have a parameter in the DATA TRANSFER, so the decoder does not
/// support them.
///
/// The tolerant mode reports these deviations:
///
/// - [`Deviation::SessionLengthNotShortest`] (X.225 8.2.5).
/// - [`Deviation::SessionParameterOrder`], for each parameter whose code is not larger than the
///   code directly before it (X.225 8.2.6). Each group has its own order.
/// - [`Deviation::SessionParameterNotPermitted`]. The decoder skips the parameter.
/// - [`Deviation::SessionUserDataOver512`].
///
/// It can report a deviation and then return an error. A parameter has two octets or more, and it
/// can have more than one deviation. A hostile TSDU can therefore give about one deviation report
/// for each octet.
///
/// # Errors
///
/// The offset of an error is the position of the octet that is wrong.
///
/// - [`DecodeErrorKind::Truncated`] at offset 0 if the input is empty, if the SPDU passes the end
///   of the input, or if a data TSDU ends before its user information (X.225 8.3.11.4).
/// - [`DecodeErrorKind::UnknownPdu`] if the identifier is not one of an [`Spdu`]. Also if the first
///   octet is the one of [`DATA_HEADER`], and a later octet is different from the header.
/// - [`DecodeErrorKind::InvalidLength`] if octets follow the SPDU, or if a parameter passes the end
///   of its SPDU or of its group. Also if a parameter that the decoder reads has a length that is
///   not permitted.
/// - [`DecodeErrorKind::InvalidValue`] if a parameter that the decoder reads occurs two times, or
///   if the parameters 193 and 194 both have octets (X.225 7.1.1). The strict mode rejects a
///   repeated parameter by its order.
/// - [`DecodeErrorKind::Rejected`] in the strict mode for each deviation of the list above.
pub fn decode<'a>(tsdu: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Spdu<'a>, DecodeError> {
    let truncated = error(DecodeErrorKind::Truncated, 0);
    let (&si, after_si) = tsdu.split_first().ok_or(truncated)?;
    let (table, spdu): (Table, fn(Values<'a>) -> Spdu<'a>) = match si {
        SI_GIVE_TOKENS => return decode_data(tsdu),
        SI_CONNECT => (CONNECT_PARAMETERS, |v| Spdu::Connect(v.connect_accept())),
        SI_ACCEPT => (ACCEPT_PARAMETERS, |v| Spdu::Accept(v.connect_accept())),
        SI_REFUSE => (REFUSE_PARAMETERS, |v| Spdu::Refuse(v.refuse())),
        SI_FINISH => (FINISH_PARAMETERS, |v| Spdu::Finish(v.release())),
        SI_DISCONNECT => (DISCONNECT_PARAMETERS, |v| Spdu::Disconnect(v.release())),
        SI_NOT_FINISHED => (DISCONNECT_PARAMETERS, |v| Spdu::NotFinished(v.release())),
        SI_ABORT => (ABORT_PARAMETERS, |v| Spdu::Abort(v.release())),
        SI_ABORT_ACCEPT => (ABORT_ACCEPT_PARAMETERS, |_| Spdu::AbortAccept),
        _ => return Err(error(DecodeErrorKind::UnknownPdu, 0)),
    };
    let body = split_value(after_si).ok_or(truncated)?;
    if !body.is_shortest {
        ctx.tolerate(Deviation::SessionLengthNotShortest, Layer::Session, 1)?;
    }
    let end = tsdu.len().saturating_sub(body.rest.len());
    if !body.rest.is_empty() {
        return Err(error(DecodeErrorKind::InvalidLength, end));
    }
    Values::decode(Parameters::new(body.value, end, table), ctx).map(spdu)
}

fn decode_data(tsdu: &[u8]) -> Result<Spdu<'_>, DecodeError> {
    let wrong = tsdu
        .iter()
        .zip(&DATA_HEADER)
        .position(|(octet, expected)| octet != expected);
    if let Some(offset) = wrong {
        return Err(error(DecodeErrorKind::UnknownPdu, offset));
    }
    match tsdu.get(DATA_HEADER.len()..) {
        None | Some([]) => Err(error(DecodeErrorKind::Truncated, 0)),
        Some(information) => Ok(Spdu::Data(information)),
    }
}

const fn error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
    DecodeError {
        kind,
        layer: Layer::Session,
        offset,
    }
}

/// A value that has its length in front of it.
struct LengthValue<'a> {
    value: &'a [u8],
    /// The octets after the value.
    rest: &'a [u8],
    /// `false` if the length has three octets and one octet is sufficient.
    is_shortest: bool,
}

/// Splits a value from the octets after it. The input starts with the length of the value. Returns
/// `None` if the input ends before the value does.
fn split_value(octets: &[u8]) -> Option<LengthValue<'_>> {
    let (len, is_shortest, after_len) = match *octets {
        [LONG_LENGTH, high, low, ref after_len @ ..] => {
            let len = u16::from_be_bytes([high, low]);
            (len, len >= u16::from(LONG_LENGTH), after_len)
        }
        [] | [LONG_LENGTH, ..] => return None,
        [len, ref after_len @ ..] => (u16::from(len), true, after_len),
    };
    let (value, rest) = after_len.split_at_checked(usize::from(len))?;
    Some(LengthValue {
        value,
        rest,
        is_shortest,
    })
}

/// The parameters of an SPDU or of a group that the decoder did not examine yet.
struct Parameters<'a> {
    rest: &'a [u8],
    /// The offset of the end of `rest`.
    end: usize,
    table: Table,
    /// The code of the parameter before `rest`.
    previous: Option<u8>,
}

/// A parameter, before the decoder examines its value.
struct Parameter<'a> {
    rule: Rule,
    code_offset: usize,
    len_offset: usize,
    value: &'a [u8],
    /// The offset of the end of the value.
    end: usize,
}

impl<'a> Parameters<'a> {
    const fn new(octets: &'a [u8], end: usize, table: Table) -> Self {
        Self {
            rest: octets,
            end,
            table,
            previous: None,
        }
    }

    /// Splits off one parameter, and applies the rules that do not depend on its value. Returns
    /// `None` if there are no more parameters.
    fn split_next(
        &mut self,
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<Option<Parameter<'a>>, DecodeError> {
        let Some((&code, after_code)) = self.rest.split_first() else {
            return Ok(None);
        };
        let code_offset = self.end.saturating_sub(self.rest.len());
        let len_offset = code_offset.saturating_add(1);
        if after_code.is_empty() {
            return Err(error(DecodeErrorKind::InvalidLength, code_offset));
        }
        let LengthValue {
            value,
            rest,
            is_shortest,
        } = split_value(after_code).ok_or(error(DecodeErrorKind::InvalidLength, len_offset))?;
        if !is_shortest {
            let deviation = Deviation::SessionLengthNotShortest;
            ctx.tolerate(deviation, Layer::Session, len_offset)?;
        }
        if self.previous.is_some_and(|previous| code <= previous) {
            let deviation = Deviation::SessionParameterOrder;
            ctx.tolerate(deviation, Layer::Session, code_offset)?;
        }
        let permitted = self.table.iter().find(|(permitted, _)| *permitted == code);
        if permitted.is_none() && DEFINED_CODES.contains(&code) {
            let deviation = Deviation::SessionParameterNotPermitted { code };
            ctx.tolerate(deviation, Layer::Session, code_offset)?;
        }
        self.previous = Some(code);
        self.rest = rest;
        Ok(Some(Parameter {
            rule: permitted.map_or(Rule::Skip, |&(_, rule)| rule),
            code_offset,
            len_offset,
            value,
            end: self.end.saturating_sub(rest.len()),
        }))
    }
}

impl Field {
    /// Returns the lengths of the value (X.225, Tables 11 and 14 to 19).
    const fn lengths(self) -> RangeInclusive<usize> {
        match self {
            Self::TransportDisconnect | Self::ProtocolOptions | Self::Version => 1..=1,
            Self::UserRequirements => 2..=2,
            Self::CallingSsel | Self::CalledSsel => 1..=16,
            Self::Reason | Self::UserData | Self::ExtendedUserData => 1..=usize::MAX,
        }
    }
}

/// The values that the decoder reads. A value is `None` if its parameter does not occur, and it can
/// be empty if its parameter is not mandatory.
#[derive(Default)]
struct Values<'a> {
    transport_disconnect: Option<&'a [u8]>,
    protocol_options: Option<&'a [u8]>,
    user_requirements: Option<&'a [u8]>,
    version: Option<&'a [u8]>,
    reason: Option<&'a [u8]>,
    calling_ssel: Option<&'a [u8]>,
    called_ssel: Option<&'a [u8]>,
    /// The value of parameter 193. If it has octets, parameter 194 has none.
    user_data: Option<&'a [u8]>,
    /// The value of parameter 194.
    extended_user_data: Option<&'a [u8]>,
}

impl<'a> Values<'a> {
    fn decode(
        mut parameters: Parameters<'a>,
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<Self, DecodeError> {
        let mut values = Self::default();
        while let Some(parameter) = parameters.split_next(ctx)? {
            if let Rule::Group(table) = parameter.rule {
                let mut members = Parameters::new(parameter.value, parameter.end, table);
                while let Some(member) = members.split_next(ctx)? {
                    values.read(&member, ctx)?;
                }
            } else {
                values.read(&parameter, ctx)?;
            }
        }
        Ok(values)
    }

    /// Keeps the value of the parameter, if the decoder reads it.
    fn read(
        &mut self,
        parameter: &Parameter<'a>,
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<(), DecodeError> {
        let (field, is_mandatory) = match parameter.rule {
            // No table has a group inside a group.
            Rule::Skip | Rule::Group(_) => return Ok(()),
            Rule::Mandatory(field) => (field, true),
            Rule::Optional(field) => (field, false),
            Rule::ConnectUserData => (Field::UserData, false),
        };
        let len = parameter.value.len();
        let slot = self.slot(field);
        if slot.is_some() {
            return Err(error(DecodeErrorKind::InvalidValue, parameter.code_offset));
        }
        if !field.lengths().contains(&len) && (is_mandatory || len != 0) {
            return Err(error(DecodeErrorKind::InvalidLength, parameter.len_offset));
        }
        *slot = Some(parameter.value);
        let has_octets = |value: Option<&[u8]>| value.is_some_and(|value| !value.is_empty());
        if has_octets(self.user_data) && has_octets(self.extended_user_data) {
            return Err(error(DecodeErrorKind::InvalidValue, parameter.code_offset));
        }
        if matches!(parameter.rule, Rule::ConnectUserData) && len > MAX_CONNECT_USER_DATA {
            let deviation = Deviation::SessionUserDataOver512;
            ctx.tolerate(deviation, Layer::Session, parameter.len_offset)?;
        }
        Ok(())
    }

    const fn slot(&mut self, field: Field) -> &mut Option<&'a [u8]> {
        match field {
            Field::TransportDisconnect => &mut self.transport_disconnect,
            Field::ProtocolOptions => &mut self.protocol_options,
            Field::UserRequirements => &mut self.user_requirements,
            Field::Version => &mut self.version,
            Field::Reason => &mut self.reason,
            Field::CallingSsel => &mut self.calling_ssel,
            Field::CalledSsel => &mut self.called_ssel,
            Field::UserData => &mut self.user_data,
            Field::ExtendedUserData => &mut self.extended_user_data,
        }
    }

    fn connect_accept(self) -> ConnectAccept<'a> {
        let user_data = self.user_data.unwrap_or_default();
        let extended_user_data = self.extended_user_data.filter(|_| user_data.is_empty());
        ConnectAccept {
            protocol_options: first(self.protocol_options),
            version: first(self.version),
            user_requirements: match self.user_requirements {
                Some(&[high, low]) => Some(u16::from_be_bytes([high, low])),
                _ => None,
            },
            calling_ssel: self.calling_ssel.filter(|ssel| !ssel.is_empty()),
            called_ssel: self.called_ssel.filter(|ssel| !ssel.is_empty()),
            user_data: extended_user_data.unwrap_or(user_data),
            extended_user_data: extended_user_data.is_some(),
        }
    }

    fn refuse(self) -> Refuse<'a> {
        Refuse {
            transport_disconnect: first(self.transport_disconnect),
            reason: first(self.reason),
            reason_data: self
                .reason
                .and_then(|reason| reason.get(1..))
                .unwrap_or_default(),
        }
    }

    fn release(self) -> Release<'a> {
        Release {
            transport_disconnect: first(self.transport_disconnect),
            user_data: self.user_data.unwrap_or_default(),
        }
    }
}

/// Returns the first octet of a value. It is `None` for an empty value, which means "absent".
fn first(value: Option<&[u8]>) -> Option<u8> {
    value?.first().copied()
}

impl Spdu<'_> {
    /// Writes the SPDU in front of the octets that the writer holds.
    ///
    /// Use an empty writer: the octets that it already holds become the octets after the SPDU, and
    /// only a data TSDU permits them. To send those octets as data, call [`wrap_data`].
    ///
    /// The function writes the parameters in the order of their codes, with the shortest form of
    /// each length. It omits a field that is `None` and user data that is empty. A CONNECT with
    /// [`extended_user_data`](ConnectAccept::extended_user_data) always has parameter 194.
    ///
    /// The function does not examine the values, the length of a selector, or a field that X.225
    /// makes mandatory. It also does not examine the two limits for the user data of a CONNECT.
    /// They are 512 octets in parameter 193, and 10,240 octets in parameter 194. [`decode`] can
    /// reject the result, for example if the information of a [`Data`](Self::Data) is empty. An
    /// empty selector decodes as `None`.
    ///
    /// # Errors
    ///
    /// A call that returns an error adds no octets.
    ///
    /// - [`EncodeError::InvalidValue`] if the SPDU has no parameter for a field:
    ///   [`extended_user_data`](ConnectAccept::extended_user_data) in an ACCEPT, or
    ///   [`transport_disconnect`](Release::transport_disconnect) in a DISCONNECT or a NOT FINISHED.
    ///   Also if a REFUSE has [`reason_data`](Refuse::reason_data) and no reason.
    /// - [`EncodeError::ValueTooLarge`] if the parameters of the SPDU have more than 65,535 octets.
    ///   User information is not a parameter.
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.all_or_none(|w| {
            let start = w.len();
            let si = match self {
                Self::Connect(connect) => {
                    connect.encode(w)?;
                    SI_CONNECT
                }
                Self::Accept(accept) => {
                    if accept.extended_user_data {
                        return Err(EncodeError::InvalidValue);
                    }
                    accept.encode(w)?;
                    SI_ACCEPT
                }
                Self::Refuse(refuse) => {
                    refuse.encode(w)?;
                    SI_REFUSE
                }
                Self::Finish(release) => {
                    release.encode(w)?;
                    SI_FINISH
                }
                Self::Disconnect(release) => {
                    release.encode_without_disconnect(w)?;
                    SI_DISCONNECT
                }
                Self::NotFinished(release) => {
                    release.encode_without_disconnect(w)?;
                    SI_NOT_FINISHED
                }
                Self::Abort(release) => {
                    release.encode(w)?;
                    SI_ABORT
                }
                Self::AbortAccept => SI_ABORT_ACCEPT,
                Self::Data(information) => {
                    w.prepend(information)?;
                    return wrap_data(w);
                }
            };
            encode_header(w, si, start)
        })
    }
}

/// Prepends [`DATA_HEADER`] to the octets that the writer holds.
///
/// All octets of the writer become the user information of one data TSDU. X.225 8.3.11.4 requires
/// one octet or more. This function does not check it.
///
/// # Errors
///
/// [`EncodeError::BufferFull`] if the buffer does not have space for the header. The call then adds
/// no octets.
pub fn wrap_data(w: &mut Writer<'_>) -> Result<(), EncodeError> {
    w.prepend(&DATA_HEADER)
}

// After an error, the functions below can leave a part of their octets in the writer.

impl ConnectAccept<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.extended_user_data {
            encode_parameter(w, Field::ExtendedUserData, self.user_data)?;
        } else {
            encode_user_data(w, self.user_data)?;
        }
        if let Some(selector) = self.called_ssel {
            encode_parameter(w, Field::CalledSsel, selector)?;
        }
        if let Some(selector) = self.calling_ssel {
            encode_parameter(w, Field::CallingSsel, selector)?;
        }
        if let Some(units) = self.user_requirements {
            encode_parameter(w, Field::UserRequirements, &units.to_be_bytes())?;
        }
        if self.protocol_options.is_none() && self.version.is_none() {
            return Ok(());
        }
        let start = w.len();
        if let Some(version) = self.version {
            encode_parameter(w, Field::Version, &[version])?;
        }
        if let Some(options) = self.protocol_options {
            encode_parameter(w, Field::ProtocolOptions, &[options])?;
        }
        encode_header(w, CONNECT_ACCEPT_ITEM, start)
    }
}

impl Refuse<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if let Some(reason) = self.reason {
            let start = w.len();
            w.prepend(self.reason_data)?;
            w.prepend(&[reason])?;
            encode_header(w, Field::Reason as u8, start)?;
        } else if !self.reason_data.is_empty() {
            return Err(EncodeError::InvalidValue);
        }
        encode_transport_disconnect(w, self.transport_disconnect)
    }
}

impl Release<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        encode_user_data(w, self.user_data)?;
        encode_transport_disconnect(w, self.transport_disconnect)
    }

    /// Writes the parameters of an SPDU that does not permit parameter 17.
    fn encode_without_disconnect(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.transport_disconnect.is_some() {
            return Err(EncodeError::InvalidValue);
        }
        encode_user_data(w, self.user_data)
    }
}

fn encode_user_data(w: &mut Writer<'_>, user_data: &[u8]) -> Result<(), EncodeError> {
    if user_data.is_empty() {
        return Ok(());
    }
    encode_parameter(w, Field::UserData, user_data)
}

fn encode_transport_disconnect(w: &mut Writer<'_>, value: Option<u8>) -> Result<(), EncodeError> {
    match value {
        Some(octet) => encode_parameter(w, Field::TransportDisconnect, &[octet]),
        None => Ok(()),
    }
}

fn encode_parameter(w: &mut Writer<'_>, field: Field, value: &[u8]) -> Result<(), EncodeError> {
    let start = w.len();
    w.prepend(value)?;
    encode_header(w, field as u8, start)
}

/// Writes a code and a length. The length counts the octets that the writer got after it had
/// `start` octets.
fn encode_header(w: &mut Writer<'_>, code: u8, start: usize) -> Result<(), EncodeError> {
    let len =
        u16::try_from(w.len().saturating_sub(start)).map_err(|_| EncodeError::ValueTooLarge)?;
    match len.to_be_bytes() {
        [0, len] if len != LONG_LENGTH => w.prepend(&[code, len]),
        [high, low] => w.prepend(&[code, LONG_LENGTH, high, low]),
    }
}

#[cfg(test)]
mod tests {
    use core::ops::RangeInclusive;

    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::*;
    use crate::dialect::Mode;
    use crate::limits::Limits;
    use crate::testdata::{ACCEPT, CONNECT, DATA};

    const NF: u8 = 8;
    const FN: u8 = 9;
    const DN: u8 = 10;
    const RF: u8 = 12;
    const CN: u8 = 13;
    const AC: u8 = 14;
    const AB: u8 = 25;
    const AA: u8 = 26;

    /// Each code that X.225 defines for at least one SPDU.
    const DEFINED: [u8; 35] = [
        1, 5, 9, 10, 11, 12, 15, 16, 17, 19, 20, 21, 22, 23, 24, 25, 26, 27, 33, 41, 42, 46, 49,
        50, 51, 52, 53, 54, 55, 56, 57, 58, 60, 193, 194,
    ];

    type Decoded<'a> = (Result<Spdu<'a>, DecodeError>, Vec<Deviation>);

    fn decode_with(mode: Mode, input: &[u8]) -> Decoded<'_> {
        let limits = Limits::default();
        let mut deviations = Vec::new();
        let result = decode(input, &mut DecodeCtx::new(mode, &limits, &mut deviations));
        (result, deviations)
    }

    fn strict(input: &[u8]) -> Decoded<'_> {
        decode_with(Mode::Strict, input)
    }

    fn tolerant(input: &[u8]) -> Decoded<'_> {
        decode_with(Mode::Tolerant, input)
    }

    fn session_error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
        DecodeError {
            kind,
            layer: Layer::Session,
            offset,
        }
    }

    /// Asserts that both modes give this result, and that the tolerant mode reports nothing.
    #[track_caller]
    fn assert_both(input: &[u8], expected: Result<Spdu<'_>, DecodeError>) {
        for decoder in [strict, tolerant] {
            assert_eq!(decoder(input), (expected, vec![]), "{input:02X?}");
        }
    }

    /// Asserts that the strict mode rejects the first deviation at this offset, and that the
    /// tolerant mode reports all of them and gives this result.
    #[track_caller]
    fn assert_deviations(
        input: &[u8],
        deviations: &[Deviation],
        offset: usize,
        expected: Result<Spdu<'_>, DecodeError>,
    ) {
        let rejected = session_error(DecodeErrorKind::Rejected(deviations[0]), offset);
        assert_eq!(strict(input), (Err(rejected), vec![]), "{input:02X?}");
        assert_eq!(
            tolerant(input),
            (expected, deviations.to_vec()),
            "{input:02X?}"
        );
    }

    /// Returns an SPDU or a parameter: the code, the length in its shortest form, and the value.
    fn unit(code: u8, value: &[u8]) -> Vec<u8> {
        let len = u16::try_from(value.len()).unwrap();
        let [high, low] = len.to_be_bytes();
        let header = if len < 255 {
            vec![code, low]
        } else {
            vec![code, 0xFF, high, low]
        };
        [&header, value].concat()
    }

    /// Returns an SPDU with these parameters, which are inside the group if there is one. The
    /// first parameter is then at offset 4, and if not, at offset 2.
    fn nested(si: u8, group: Option<u8>, parameters: &[u8]) -> Vec<u8> {
        match group {
            Some(code) => unit(si, &unit(code, parameters)),
            None => unit(si, parameters),
        }
    }

    /// Returns the octets that `encode` writes to an empty writer.
    fn encoded(spdu: &Spdu<'_>) -> Result<Vec<u8>, EncodeError> {
        let mut buf = vec![0xEE; 200_000];
        let mut w = Writer::new(&mut buf);
        spdu.encode(&mut w)?;
        Ok(w.as_bytes().to_vec())
    }

    fn with_user_data(user_data: &[u8]) -> ConnectAccept<'_> {
        ConnectAccept {
            user_data,
            ..ConnectAccept::default()
        }
    }

    fn release(user_data: &[u8]) -> Release<'_> {
        Release {
            user_data,
            ..Release::default()
        }
    }

    #[test]
    fn decodes_connect_and_accept_of_the_capture() {
        let Spdu::Connect(cn) = strict(CONNECT).0.unwrap() else {
            panic!("not CONNECT")
        };
        assert_eq!(
            (cn.protocol_options, cn.version, cn.user_requirements),
            (Some(0), Some(2), Some(0x0002))
        );
        assert_eq!(
            (cn.calling_ssel, cn.called_ssel),
            (Some(&[0x00, 0x01][..]), Some(&[0x00, 0x02][..]))
        );
        assert_eq!(
            (
                cn.user_data.len(),
                &cn.user_data[..3],
                cn.extended_user_data
            ),
            (166, &[0x31, 0x81, 0xA3][..], false)
        );
        let Spdu::Accept(ac) = strict(ACCEPT).0.unwrap() else {
            panic!("not ACCEPT")
        };
        assert_eq!(
            (ac.calling_ssel, ac.called_ssel, ac.user_data.len()),
            (None, None, 135)
        );
    }

    #[test]
    fn decodes_data_release_and_abort() {
        assert_eq!(strict(DATA).0.unwrap(), Spdu::Data(&DATA[4..]));
        assert_eq!(
            strict(&[0x09, 0x04, 0xC1, 0x02, 0xAA, 0xBB]).0.unwrap(),
            Spdu::Finish(Release {
                transport_disconnect: None,
                user_data: &[0xAA, 0xBB]
            })
        );
        assert_eq!(
            strict(&[0x19, 0x05, 0x11, 0x01, 0x0B, 0xC1, 0x00])
                .0
                .unwrap(),
            Spdu::Abort(Release {
                transport_disconnect: Some(0x0B),
                user_data: &[]
            })
        );
        assert_eq!(strict(&[0x1A, 0x00]).0.unwrap(), Spdu::AbortAccept);
    }

    #[test]
    fn reads_a_three_octet_length() {
        let mut spdu = vec![0x0A, 0xFF, 0x01, 0x04, 0xC1, 0xFF, 0x01, 0x00];
        spdu.extend(vec![0x55; 256]);
        let Spdu::Disconnect(dn) = strict(&spdu).0.unwrap() else {
            panic!("not DISCONNECT")
        };
        assert_eq!(dn.user_data.len(), 256);
    }

    #[test]
    fn applies_the_two_modes() {
        let unknown = [0x0A, 0x03, 0x7B, 0x01, 0x00];
        for decoder in [strict, tolerant] {
            let (result, deviations) = decoder(&unknown);
            assert!(result.is_ok());
            assert_eq!(deviations, vec![]);
        }
        let not_permitted = [0x0A, 0x03, 0x33, 0x01, 0x00];
        assert_eq!(
            strict(&not_permitted).0.unwrap_err().kind,
            DecodeErrorKind::Rejected(Deviation::SessionParameterNotPermitted { code: 0x33 })
        );
        assert_eq!(
            tolerant(&not_permitted).1,
            vec![Deviation::SessionParameterNotPermitted { code: 0x33 }]
        );
        assert_eq!(
            strict(&[0x63, 0x00]).0.unwrap_err().kind,
            DecodeErrorKind::UnknownPdu
        );
        assert_eq!(
            strict(&[0x0D, 0xFF, 0xFF, 0xFF]).0.unwrap_err().kind,
            DecodeErrorKind::Truncated
        );
        assert_eq!(
            strict(&[0x01, 0x00, 0x02, 0x00]).0.unwrap_err().kind,
            DecodeErrorKind::UnknownPdu
        ); // GIVE TOKENS with no DATA TRANSFER
    }

    #[test]
    fn encoding_gives_the_bytes_of_the_capture() {
        for vector in [CONNECT, ACCEPT, DATA] {
            let spdu = strict(vector).0.unwrap();
            let mut buf = [0u8; 512];
            let mut w = Writer::new(&mut buf);
            spdu.encode(&mut w).unwrap();
            assert_eq!(w.as_bytes(), vector);
        }
    }

    #[test]
    fn a_data_tsdu_has_the_full_header_and_user_information() {
        let truncated = Err(session_error(DecodeErrorKind::Truncated, 0));
        let unknown = |offset| Err(session_error(DecodeErrorKind::UnknownPdu, offset));
        let cases: [(&[u8], _); 13] = [
            (&[], truncated),
            (&[0x01], truncated),
            (&[0x01, 0x00], truncated),
            (&[0x01, 0x00, 0x01], truncated),
            (&[0x01, 0x00, 0x01, 0x00], truncated),
            (&[0x01, 0x00, 0x01, 0x00, 0xAA], Ok(Spdu::Data(&[0xAA]))),
            // The user information looks like a second header.
            (
                &[0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00],
                Ok(Spdu::Data(&[0x01, 0x00, 0x01, 0x00])),
            ),
            // DATA TRANSFER with an Enclosure Item, which marks a segment.
            (
                &[0x01, 0x00, 0x01, 0x03, 0x19, 0x01, 0x03, 0xAA, 0xBB],
                unknown(3),
            ),
            // GIVE TOKENS with a Token Item.
            (
                &[0x01, 0x03, 0x10, 0x01, 0x00, 0x01, 0x00, 0xAA],
                unknown(1),
            ),
            (&[0x01, 0x01], unknown(1)),
            (&[0x01, 0x00, 0x09], unknown(2)),
            (&[0x01, 0x00, 0x02, 0x00, 0xAA], unknown(2)),
            (&[0x01, 0x00, 0x01, 0xFF, 0x00, 0x00, 0xAA], unknown(3)),
        ];
        for (input, expected) in cases {
            assert_both(input, expected);
        }
    }

    #[test]
    fn an_identifier_that_is_not_in_the_table_is_unknown() {
        for si in 0..=u8::MAX {
            if matches!(si, 1 | NF | FN | DN | RF | CN | AC | AB | AA) {
                continue;
            }
            let expected = Err(session_error(DecodeErrorKind::UnknownPdu, 0));
            for input in [&[si][..], &[si, 0x00], &[si, 0x05, 0xC1]] {
                assert_both(input, expected);
            }
        }
    }

    #[test]
    fn an_spdu_that_is_not_complete_is_truncated() {
        let truncated = Err(session_error(DecodeErrorKind::Truncated, 0));
        let long = unit(DN, &unit(0xC1, &[0x55; 300]));
        for input in [CONNECT, ACCEPT, &long, &[0x1A, 0x00]] {
            for cut in 0..input.len() {
                assert_both(&input[..cut], truncated);
            }
        }
        // The length has three octets and is not in its shortest form.
        assert_both(&[0x0A, 0xFF, 0x00, 0x01], truncated);
    }

    #[test]
    fn a_parameter_length_that_does_not_agree_with_the_data_is_an_error() {
        // Each row has the parameters of an ACCEPT, and the offset of the error.
        let cases: [(&[u8], usize); 14] = [
            // No length octet.
            (&[0xC1], 2),
            (&[0x7B], 2),
            (&[0x14, 0x02, 0x00, 0x02, 0xC1], 6),
            (&[0x05, 0x01, 0x13], 4),
            // A part of a length with three octets.
            (&[0xC1, 0xFF], 3),
            (&[0xC1, 0xFF, 0x00], 3),
            (&[0x05, 0x03, 0x15, 0xFF, 0x00], 5),
            // The value passes the end of the SPDU.
            (&[0xC1, 0x02, 0xAA], 3),
            (&[0x7B, 0x01], 3),
            (&[0x05, 0x04, 0x13, 0x01, 0x00], 3),
            (&[0xC1, 0xFF, 0x01, 0x00, 0xAA], 3),
            // This length is also not in its shortest form.
            (&[0xC1, 0xFF, 0x00, 0x02, 0xAA], 3),
            // The value passes the end of its group, but not the end of the SPDU.
            (&[0x05, 0x03, 0x13, 0x02, 0x00, 0x14, 0x02, 0x00, 0x02], 5),
            (&[0x01, 0x02, 0x0B, 0x01, 0xC1, 0x00], 5),
        ];
        for (parameters, offset) in cases {
            let expected = Err(session_error(DecodeErrorKind::InvalidLength, offset));
            assert_both(&unit(AC, parameters), expected);
        }
    }

    #[test]
    fn a_three_octet_length_below_255_is_a_deviation() {
        let long = Deviation::SessionLengthNotShortest;
        let value = [0x55; 255];
        // The length of an SPDU.
        assert_deviations(
            &[0x0A, 0xFF, 0x00, 0x03, 0xC1, 0x01, 0xAA],
            &[long],
            1,
            Ok(Spdu::Disconnect(release(&[0xAA]))),
        );
        assert_deviations(&[0x1A, 0xFF, 0x00, 0x00], &[long], 1, Ok(Spdu::AbortAccept));
        let input = [&[0x0A, 0xFF, 0x00, 0xFE, 0xC1, 0xFC], &value[..252]].concat();
        let expected = Ok(Spdu::Disconnect(release(&value[..252])));
        assert_deviations(&input, &[long], 1, expected);
        let input = [&[0x0A, 0xFF, 0x00, 0xFF, 0xC1, 0xFD], &value[..253]].concat();
        assert_both(&input, Ok(Spdu::Disconnect(release(&value[..253]))));

        // The length of a parameter.
        let input = unit(DN, &[&[0xC1, 0xFF, 0x00, 0xFE], &value[..254]].concat());
        let expected = Ok(Spdu::Disconnect(release(&value[..254])));
        assert_deviations(&input, &[long], 5, expected);
        let input = unit(DN, &[&[0xC1, 0xFF, 0x00, 0xFF], &value[..]].concat());
        assert_both(&input, Ok(Spdu::Disconnect(release(&value))));
        // A parameter that the decoder skips.
        assert_deviations(
            &unit(DN, &[0x7B, 0xFF, 0x00, 0x01, 0x00]),
            &[long],
            3,
            Ok(Spdu::Disconnect(release(&[]))),
        );
        // A group, and a parameter inside it.
        let version = Ok(Spdu::Accept(ConnectAccept {
            version: Some(2),
            ..ConnectAccept::default()
        }));
        let input = unit(AC, &[0x05, 0xFF, 0x00, 0x03, 0x16, 0x01, 0x02]);
        assert_deviations(&input, &[long], 3, version);
        let input = unit(AC, &[0x05, 0x05, 0x16, 0xFF, 0x00, 0x01, 0x02]);
        assert_deviations(&input, &[long], 5, version);
    }

    #[test]
    fn octets_after_an_spdu_are_an_error() {
        let long = unit(FN, &unit(0xC1, &[0x55; 300]));
        for spdu in [CONNECT, ACCEPT, &long, &[0x0A, 0x00], &[0x1A, 0x00]] {
            let expected = Err(session_error(DecodeErrorKind::InvalidLength, spdu.len()));
            for rest in [&[0x00][..], &[0xC1, 0x00], DATA] {
                assert_both(&[spdu, rest].concat(), expected);
            }
        }
    }

    #[test]
    fn each_spdu_permits_only_the_codes_of_its_table() {
        /// An SPDU, a group in it, the codes that it permits, and the codes that the decoder reads.
        type Table<'a> = (u8, Option<u8>, &'a [u8], &'a [u8]);
        let connect_accept_item = [19, 21, 22, 23, 26, 55, 56, 57, 58];
        let read = [20, 51, 52, 193, 194];
        let tables: [Table<'_>; 13] = [
            (CN, None, &[1, 5, 20, 51, 52, 60, 193, 194], &read),
            (CN, Some(1), &[10, 11, 12], &[]),
            (CN, Some(5), &connect_accept_item, &[19, 22]),
            (AC, None, &[1, 5, 16, 20, 25, 51, 52, 193], &read[..4]),
            (AC, Some(1), &[9, 11, 12], &[]),
            (AC, Some(5), &connect_accept_item, &[19, 22]),
            (RF, None, &[1, 17, 20, 22, 25, 50], &[17, 50]),
            (RF, Some(1), &[9, 11, 12], &[]),
            (FN, None, &[17, 25, 193], &[17, 193]),
            (DN, None, &[25, 193], &[193]),
            (NF, None, &[25, 193], &[193]),
            (AB, None, &[17, 25, 49, 193], &[17, 193]),
            (AA, None, &[], &[]),
        ];
        for (si, group, permitted, read) in tables {
            let empty = nested(si, group, &[]);
            let empty = strict(&empty).0.unwrap();
            for code in 0..=u8::MAX {
                let value: &[u8] = match code {
                    1 | 5 => &[],
                    20 => &[0x00, 0x02],
                    // The decoder does not examine the length of a parameter that it skips.
                    _ => &[0x07],
                };
                let input = nested(si, group, &unit(code, value));
                if DEFINED.contains(&code) && !permitted.contains(&code) {
                    let deviation = Deviation::SessionParameterNotPermitted { code };
                    let offset = if group.is_some() { 4 } else { 2 };
                    assert_deviations(&input, &[deviation], offset, Ok(empty));
                } else {
                    let spdu = strict(&input).0.unwrap();
                    assert_eq!(spdu != empty, read.contains(&code), "{input:02X?}");
                    assert_both(&input, Ok(spdu));
                }
            }
        }
    }

    #[test]
    fn a_parameter_that_the_decoder_does_not_read_is_skipped_by_its_length() {
        // Each value looks like a parameter that the decoder reads.
        let group = [
            &[0x13, 0x01, 0x05][..],      // 19, which the decoder reads
            &[0x15, 0x03, 0x16, 0x01, 9], // 21, which X.225 permits here
            &[0x16, 0x01, 0x02],          // 22, which the decoder reads
            &[0x18, 0x03, 0x16, 0x01, 9], // 24, which X.225 defines for other SPDUs
            &[0x7B, 0x03, 0x16, 0x01, 9], // 123, which X.225 does not define
        ]
        .concat();
        let parameters = [
            &unit(0x05, &group)[..],
            &[0x10, 0x03, 0xC1, 0x01, 9], // 16, which X.225 permits here
            &[0x14, 0x02, 0x01, 0x02],    // 20, which the decoder reads
            &[0x21, 0x03, 0xC1, 0x01, 9], // 33, which X.225 defines for other SPDUs
            &[0x7B, 0x03, 0xC1, 0x01, 9], // 123, which X.225 does not define
            &[0xC1, 0x01, 0xAA],          // 193, which the decoder reads
        ]
        .concat();
        let expected = Spdu::Accept(ConnectAccept {
            protocol_options: Some(5),
            version: Some(2),
            user_requirements: Some(0x0102),
            user_data: &[0xAA],
            ..ConnectAccept::default()
        });
        assert_deviations(
            &unit(AC, &parameters),
            &[
                Deviation::SessionParameterNotPermitted { code: 24 },
                Deviation::SessionParameterNotPermitted { code: 33 },
            ],
            15,
            Ok(expected),
        );
    }

    #[test]
    fn a_connect_can_have_parameters_that_the_decoder_does_not_read() {
        let identifier = [
            unit(10, b"calling reference"),
            unit(11, &[0x17, 0x0D, 0x32, 0x36]),
            unit(12, &[0x01]),
        ]
        .concat();
        let item = [
            &[0x13, 0x01, 0x00][..],
            &[0x15, 0x04, 0x04, 0x00, 0x04, 0x00],
            &[0x16, 0x01, 0x02],
        ]
        .concat();
        let input = unit(
            CN,
            &[&unit(1, &identifier), &unit(5, &item), &CONNECT[10..]].concat(),
        );
        assert_both(&input, strict(CONNECT).0);
    }

    #[test]
    fn a_parameter_that_the_decoder_reads_has_a_permitted_length() {
        /// An SPDU, a group in it, a code, its lengths, and `true` if it is mandatory.
        type Row = (u8, Option<u8>, u8, RangeInclusive<usize>, bool);
        let rows: [Row; 21] = [
            (CN, Some(5), 19, 1..=1, true),
            (CN, Some(5), 22, 1..=1, true),
            (CN, None, 20, 2..=2, false),
            (CN, None, 51, 1..=16, false),
            (CN, None, 52, 1..=16, false),
            (CN, None, 193, 1..=20, false),
            (AC, Some(5), 19, 1..=1, true),
            (AC, Some(5), 22, 1..=1, true),
            (AC, None, 20, 2..=2, false),
            (AC, None, 51, 1..=16, false),
            (AC, None, 52, 1..=16, false),
            (AC, None, 193, 1..=20, false),
            (RF, None, 17, 1..=1, false),
            (RF, None, 50, 1..=20, false),
            (FN, None, 17, 1..=1, false),
            (FN, None, 193, 1..=20, false),
            (DN, None, 193, 1..=20, false),
            (NF, None, 193, 1..=20, false),
            (AB, None, 17, 1..=1, true),
            (AB, None, 193, 1..=20, false),
            // A length of zero also sets the flag for the extended user data.
            (CN, None, 194, 0..=20, false),
        ];
        for (si, group, code, lengths, mandatory) in rows {
            let empty = nested(si, group, &[]);
            let empty = strict(&empty).0.unwrap();
            for len in 0..=20 {
                let input = nested(si, group, &unit(code, &[0x07; 20][..len]));
                if lengths.contains(&len) {
                    let spdu = strict(&input).0.unwrap();
                    assert_ne!(spdu, empty, "{input:02X?}");
                    assert_both(&input, Ok(spdu));
                } else if len == 0 && !mandatory {
                    assert_both(&input, Ok(empty));
                } else {
                    let offset = if group.is_some() { 5 } else { 3 };
                    let error = session_error(DecodeErrorKind::InvalidLength, offset);
                    assert_both(&input, Err(error));
                }
            }
        }
    }

    #[test]
    fn a_length_of_zero_means_that_an_optional_parameter_is_absent() {
        let input = [0x0D, 8, 0x14, 0, 0x33, 0, 0x34, 0, 0xC1, 0];
        assert_both(&input, Ok(Spdu::Connect(ConnectAccept::default())));
        let input = [0x0C, 0x04, 0x11, 0x00, 0x32, 0x00];
        assert_both(&input, Ok(Spdu::Refuse(Refuse::default())));
        let input = [0x09, 0x04, 0x11, 0x00, 0xC1, 0x00];
        assert_both(&input, Ok(Spdu::Finish(Release::default())));
        // A group with no parameters.
        let input = [0x0E, 0x04, 0x01, 0x00, 0x05, 0x00];
        assert_both(&input, Ok(Spdu::Accept(ConnectAccept::default())));
        // The mandatory parameters.
        for (input, offset) in [
            (&[0x19, 0x02, 0x11, 0x00][..], 3),
            (&[0x0D, 0x04, 0x05, 0x02, 0x13, 0x00], 5),
            (&[0x0D, 0x04, 0x05, 0x02, 0x16, 0x00], 5),
        ] {
            let error = session_error(DecodeErrorKind::InvalidLength, offset);
            assert_both(input, Err(error));
        }
    }

    #[test]
    fn the_decoder_does_not_judge_the_values_or_a_missing_parameter() {
        let connect = ConnectAccept::default();
        assert_both(&[0x0D, 0x00], Ok(Spdu::Connect(connect)));
        assert_both(&[0x19, 0x00], Ok(Spdu::Abort(Release::default())));
        let values = [
            0x05, 0x06, 0x13, 0x01, 0xFF, 0x16, 0x01, 0xFF, 0x14, 0x02, 0xFF, 0xFF,
        ];
        let connect = ConnectAccept {
            protocol_options: Some(0xFF),
            version: Some(0xFF),
            user_requirements: Some(0xFFFF),
            ..connect
        };
        assert_both(&unit(CN, &values), Ok(Spdu::Connect(connect)));
        // X.225 defines no more octets after the reason 1, and it does not define the reason 99.
        for reason in [1, 99] {
            let refuse = Refuse {
                transport_disconnect: Some(0xFF),
                reason: Some(reason),
                reason_data: &[0xAA],
            };
            let parameters = [0x11, 0x01, 0xFF, 0x32, 0x02, reason, 0xAA];
            assert_both(&unit(RF, &parameters), Ok(Spdu::Refuse(refuse)));
        }
    }

    #[test]
    fn a_wrong_order_is_a_deviation() {
        let empty = ConnectAccept::default();
        // Each row has the parameters of an ACCEPT, the offset of the deviation, and the result.
        let cases: [(&[u8], usize, ConnectAccept<'_>); 9] = [
            // Two parameters that the decoder reads.
            (
                &[0x34, 0x01, 0xAA, 0x33, 0x01, 0xBB],
                5,
                ConnectAccept {
                    calling_ssel: Some(&[0xBB]),
                    called_ssel: Some(&[0xAA]),
                    ..empty
                },
            ),
            // Inside group 5.
            (
                &[0x05, 0x06, 0x16, 0x01, 0x02, 0x13, 0x01, 0x01],
                7,
                ConnectAccept {
                    protocol_options: Some(1),
                    version: Some(2),
                    ..empty
                },
            ),
            // Inside group 1.
            (&[0x01, 0x04, 0x0C, 0x00, 0x0B, 0x00], 6, empty),
            // A group after a parameter with a larger code.
            (
                &[0x14, 0x02, 0x00, 0x02, 0x05, 0x03, 0x16, 0x01, 0x02],
                6,
                ConnectAccept {
                    version: Some(2),
                    user_requirements: Some(2),
                    ..empty
                },
            ),
            // Parameters that the decoder skips.
            (&[0x19, 0x00, 0x10, 0x00], 4, empty),
            (&[0x7B, 0x00, 0x7A, 0x00], 4, empty),
            // Two equal codes that the decoder skips.
            (&[0x19, 0x00, 0x19, 0x00], 4, empty),
            (&[0x7B, 0x00, 0x7B, 0x00], 4, empty),
            // The rule compares a code with the code directly before it.
            (&[0x7B, 0x00, 0x10, 0x00, 0x19, 0x00], 4, empty),
        ];
        for (parameters, offset, accept) in cases {
            assert_deviations(
                &unit(AC, parameters),
                &[Deviation::SessionParameterOrder],
                offset,
                Ok(Spdu::Accept(accept)),
            );
        }
        // The order starts again in each group.
        let input = unit(AC, &[0x01, 0x02, 0x0C, 0x00, 0x05, 0x02, 0x0A, 0x00]);
        let not_permitted = Deviation::SessionParameterNotPermitted { code: 0x0A };
        assert_deviations(&input, &[not_permitted], 8, Ok(Spdu::Accept(empty)));
    }

    #[test]
    fn a_parameter_can_have_more_than_one_deviation() {
        let input = unit(DN, &[0xC1, 0x01, 0xAA, 0x33, 0xFF, 0x00, 0x00]);
        assert_deviations(
            &input,
            &[
                Deviation::SessionLengthNotShortest,
                Deviation::SessionParameterOrder,
                Deviation::SessionParameterNotPermitted { code: 0x33 },
            ],
            6,
            Ok(Spdu::Disconnect(release(&[0xAA]))),
        );
        let input = unit(DN, &[0xC1, 0x01, 0xAA, 0x33, 0x00]);
        assert_deviations(
            &input,
            &[
                Deviation::SessionParameterOrder,
                Deviation::SessionParameterNotPermitted { code: 0x33 },
            ],
            5,
            Ok(Spdu::Disconnect(release(&[0xAA]))),
        );
    }

    #[test]
    fn a_repeated_parameter_is_an_error() {
        let order = Deviation::SessionParameterOrder;
        for (si, group, codes) in [
            (CN, None, &[20, 51, 52, 193, 194][..]),
            (CN, Some(5), &[19, 22]),
            (AC, None, &[20, 51, 52, 193]),
            (AC, Some(5), &[19, 22]),
            (RF, None, &[17, 50]),
            (FN, None, &[17, 193]),
            (DN, None, &[193]),
            (NF, None, &[193]),
            (AB, None, &[17, 193]),
        ] {
            for &code in codes {
                let value = if code == 20 { &[0; 2][..] } else { &[0; 1] };
                let first = unit(code, value);
                let input = nested(si, group, &[&first[..], &first].concat());
                let start = if group.is_some() { 4 } else { 2 };
                let offset = first.len().checked_add(start).unwrap();
                let error = session_error(DecodeErrorKind::InvalidValue, offset);
                assert_deviations(&input, &[order], offset, Err(error));
            }
        }

        // The first one has a length of zero.
        let error = Err(session_error(DecodeErrorKind::InvalidValue, 4));
        let input = unit(CN, &[0x14, 0x00, 0x14, 0x02, 0x00, 0x02]);
        assert_deviations(&input, &[order], 4, error);
        // Parameter 19 is in two groups. The second group is at offset 7.
        let input = unit(CN, &[0x05, 0x03, 0x13, 1, 0, 0x05, 0x03, 0x13, 1, 0]);
        let error = session_error(DecodeErrorKind::InvalidValue, 9);
        assert_deviations(&input, &[order], 7, Err(error));
        // Two groups with different parameters are only in a wrong order.
        let input = unit(CN, &[0x05, 0x03, 0x13, 1, 0, 0x05, 0x03, 0x16, 1, 2]);
        let connect = ConnectAccept {
            protocol_options: Some(0),
            version: Some(2),
            ..ConnectAccept::default()
        };
        assert_deviations(&input, &[order], 7, Ok(Spdu::Connect(connect)));
    }

    #[test]
    fn user_data_and_extended_user_data_together_are_an_error() {
        let error = |offset| Err(session_error(DecodeErrorKind::InvalidValue, offset));
        let input = unit(CN, &[0xC1, 0x01, 0xAA, 0xC2, 0x01, 0xBB]);
        assert_both(&input, error(5));
        let order = [Deviation::SessionParameterOrder];
        let input = unit(CN, &[0xC2, 0x01, 0xAA, 0xC1, 0x01, 0xBB]);
        assert_deviations(&input, &order, 5, error(5));
        // The error comes before a report of more than 512 octets in parameter 193.
        let input = unit(
            CN,
            &[&[0xC2, 0x01, 0xAA], &unit(193, &[0; 513])[..]].concat(),
        );
        assert_deviations(&input, &order, 7, error(7));
    }

    #[test]
    fn user_data_with_a_length_of_zero_does_not_hide_the_other_user_data() {
        // The parameters, the two fields, and the parameters that `encode` writes.
        type Row<'a> = (&'a [u8], &'a [u8], bool, &'a [u8]);
        let connect = |user_data, extended_user_data| {
            Spdu::Connect(ConnectAccept {
                user_data,
                extended_user_data,
                ..ConnectAccept::default()
            })
        };
        let cases: [Row<'_>; 5] = [
            (&[0xC1, 1, 0xAA, 0xC2, 0], &[0xAA], false, &[0xC1, 1, 0xAA]),
            (&[0xC1, 0, 0xC2, 1, 0xBB], &[0xBB], true, &[0xC2, 1, 0xBB]),
            (&[0xC1, 0, 0xC2, 0], &[], true, &[0xC2, 0]),
            (&[0xC2, 0], &[], true, &[0xC2, 0]),
            (&[0xC1, 0], &[], false, &[]),
        ];
        for (parameters, user_data, extended, canonical) in cases {
            let spdu = connect(user_data, extended);
            assert_both(&unit(CN, parameters), Ok(spdu));
            assert_eq!(encoded(&spdu), Ok(unit(CN, canonical)));
        }
        // The same rule applies in the wrong order.
        let order = [Deviation::SessionParameterOrder];
        let input = unit(CN, &[0xC2, 0, 0xC1, 1, 0xAA]);
        assert_deviations(&input, &order, 4, Ok(connect(&[0xAA], false)));
        let input = unit(CN, &[0xC2, 1, 0xBB, 0xC1, 0]);
        assert_deviations(&input, &order, 5, Ok(connect(&[0xBB], true)));
    }

    #[test]
    fn more_than_512_octets_of_user_data_in_a_connect_are_a_deviation() {
        let octets = [0x55; 513];
        let input = unit(CN, &unit(193, &octets[..512]));
        assert_both(&input, Ok(Spdu::Connect(with_user_data(&octets[..512]))));
        assert_deviations(
            &unit(CN, &unit(193, &octets)),
            &[Deviation::SessionUserDataOver512],
            5,
            Ok(Spdu::Connect(with_user_data(&octets))),
        );
        // The limit does not apply to the extended user data or to the other SPDUs.
        let extended = ConnectAccept {
            extended_user_data: true,
            ..with_user_data(&octets)
        };
        let release = release(&octets);
        for (si, code, spdu) in [
            (CN, 194, Spdu::Connect(extended)),
            (AC, 193, Spdu::Accept(with_user_data(&octets))),
            (FN, 193, Spdu::Finish(release)),
            (DN, 193, Spdu::Disconnect(release)),
            (NF, 193, Spdu::NotFinished(release)),
            (AB, 193, Spdu::Abort(release)),
        ] {
            assert_both(&unit(si, &unit(code, &octets)), Ok(spdu));
        }
    }

    /// Asserts that the SPDU encodes to these parameters, and that they decode to the SPDU.
    #[track_caller]
    fn assert_canonical(spdu: Spdu<'_>, si: u8, parameters: &[u8]) {
        let input = unit(si, parameters);
        assert_eq!(encoded(&spdu).as_deref(), Ok(&input[..]), "{spdu:?}");
        assert_both(&input, Ok(spdu));
    }

    #[test]
    fn connect_and_accept_have_one_canonical_form() {
        let all = ConnectAccept {
            protocol_options: Some(0x01),
            version: Some(0x03),
            user_requirements: Some(0x0402),
            calling_ssel: Some(&[0xA1]),
            called_ssel: Some(&[0xB1, 0xB2]),
            user_data: &[0xC5, 0xC6],
            extended_user_data: false,
        };
        let fields = [
            0x05, 0x06, 0x13, 0x01, 0x01, 0x16, 0x01, 0x03, // group 5 with 19 and 22
            0x14, 0x02, 0x04, 0x02, // 20
            0x33, 0x01, 0xA1, // 51
            0x34, 0x02, 0xB1, 0xB2, // 52
        ];
        let parameters = [&fields[..], &[0xC1, 0x02, 0xC5, 0xC6]].concat();
        assert_canonical(Spdu::Connect(all), CN, &parameters);
        assert_canonical(Spdu::Accept(all), AC, &parameters);
        let extended = ConnectAccept {
            extended_user_data: true,
            ..all
        };
        let parameters = [&fields[..], &[0xC2, 0x02, 0xC5, 0xC6]].concat();
        assert_canonical(Spdu::Connect(extended), CN, &parameters);

        // No field, and each field alone.
        let empty = ConnectAccept::default();
        let mut one = [empty; 7];
        one[1].protocol_options = Some(0);
        one[2].version = Some(0);
        one[3].user_requirements = Some(0);
        one[4].calling_ssel = Some(&[0x01]);
        one[5].called_ssel = Some(&[0x01]);
        one[6].user_data = &[0x01];
        let parameters: [&[u8]; 7] = [
            &[],
            &[0x05, 0x03, 0x13, 0x01, 0x00],
            &[0x05, 0x03, 0x16, 0x01, 0x00],
            &[0x14, 0x02, 0x00, 0x00],
            &[0x33, 0x01, 0x01],
            &[0x34, 0x01, 0x01],
            &[0xC1, 0x01, 0x01],
        ];
        for (fields, parameters) in one.into_iter().zip(parameters) {
            assert_canonical(Spdu::Connect(fields), CN, parameters);
            assert_canonical(Spdu::Accept(fields), AC, parameters);
        }
        let extended = ConnectAccept {
            extended_user_data: true,
            ..empty
        };
        assert_canonical(Spdu::Connect(extended), CN, &[0xC2, 0x00]);
    }

    #[test]
    fn the_other_spdus_have_one_canonical_form() {
        type Variant = fn(Release<'static>) -> Spdu<'static>;
        let mut refuse = Refuse::default();
        assert_canonical(Spdu::Refuse(refuse), RF, &[]);
        refuse.reason = Some(0x81);
        assert_canonical(Spdu::Refuse(refuse), RF, &[0x32, 0x01, 0x81]);
        refuse.reason_data = &[0xAA, 0xBB, 0xCC];
        let parameters = [0x32, 0x04, 0x81, 0xAA, 0xBB, 0xCC];
        assert_canonical(Spdu::Refuse(refuse), RF, &parameters);
        refuse.transport_disconnect = Some(0x01);
        let parameters = [&[0x11, 0x01, 0x01], &parameters[..]].concat();
        assert_canonical(Spdu::Refuse(refuse), RF, &parameters);

        let variants: [(Variant, u8); 4] = [
            (Spdu::Finish, FN),
            (Spdu::Disconnect, DN),
            (Spdu::NotFinished, NF),
            (Spdu::Abort, AB),
        ];
        for (spdu, si) in variants {
            assert_canonical(spdu(release(&[])), si, &[]);
            assert_canonical(spdu(release(&[0xAA])), si, &[0xC1, 0x01, 0xAA]);
            if matches!(si, FN | AB) {
                let mut fields = release(&[]);
                fields.transport_disconnect = Some(0x0B);
                assert_canonical(spdu(fields), si, &[0x11, 0x01, 0x0B]);
                fields.user_data = &[0xAA, 0xBB];
                let parameters = [0x11, 0x01, 0x0B, 0xC1, 0x02, 0xAA, 0xBB];
                assert_canonical(spdu(fields), si, &parameters);
            }
        }
        assert_canonical(Spdu::AbortAccept, AA, &[]);
    }

    #[test]
    fn encode_writes_the_shortest_form_of_each_length() {
        let octets = [0x55; 255];
        for (len, header) in [
            // The length of the SPDU is at its border.
            (252, &[0x09, 0xFE, 0xC1, 0xFC][..]),
            (253, &[0x09, 0xFF, 0x00, 0xFF, 0xC1, 0xFD]),
            // The length of the parameter is at its border.
            (254, &[0x09, 0xFF, 0x01, 0x00, 0xC1, 0xFE]),
            (255, &[0x09, 0xFF, 0x01, 0x03, 0xC1, 0xFF, 0x00, 0xFF]),
        ] {
            let spdu = Spdu::Finish(release(&octets[..len]));
            let input = [header, &octets[..len]].concat();
            assert_eq!(encoded(&spdu).as_deref(), Ok(&input[..]), "{len}");
            assert_both(&input, Ok(spdu));
        }
    }

    #[test]
    fn a_length_above_65535_is_too_large() {
        let octets = vec![0x55; 70_000];
        // The header of the parameter has four octets.
        let largest = Spdu::Finish(release(&octets[..65_531]));
        let input = encoded(&largest).unwrap();
        assert_eq!(input[..5], [0x09, 0xFF, 0xFF, 0xFF, 0xC1]);
        assert_eq!(input.len(), 65_539);
        assert_both(&input, Ok(largest));
        for len in [65_532, 65_535, 65_536, 70_000] {
            let user_data = &octets[..len];
            let release = release(user_data);
            for spdu in [
                Spdu::Connect(with_user_data(user_data)),
                Spdu::Accept(with_user_data(user_data)),
                Spdu::Refuse(Refuse {
                    reason: Some(2),
                    reason_data: user_data,
                    ..Refuse::default()
                }),
                Spdu::Finish(release),
                Spdu::Disconnect(release),
                Spdu::NotFinished(release),
                Spdu::Abort(release),
            ] {
                assert_eq!(encoded(&spdu), Err(EncodeError::ValueTooLarge), "{len}");
            }
        }
        // User information has no length in the SPDU.
        let data = Spdu::Data(&octets);
        let input = encoded(&data).unwrap();
        assert_eq!(input, [&DATA_HEADER[..], &octets].concat());
        assert_both(&input, Ok(data));
    }

    #[test]
    fn encode_does_not_apply_the_other_limits_of_the_decoder() {
        let octets = [0x55; 513];
        let connect = |calling_ssel| {
            Spdu::Connect(ConnectAccept {
                calling_ssel: Some(calling_ssel),
                ..ConnectAccept::default()
            })
        };
        for (spdu, si, parameters) in [
            (connect(&[]), CN, unit(51, &[])),
            (connect(&octets[..17]), CN, unit(51, &octets[..17])),
            (
                Spdu::Connect(with_user_data(&octets)),
                CN,
                unit(193, &octets),
            ),
        ] {
            assert_eq!(encoded(&spdu), Ok(unit(si, &parameters)));
        }
        assert_eq!(encoded(&Spdu::Data(&[])).unwrap(), DATA_HEADER);
    }

    #[test]
    fn a_value_that_encode_rejects_adds_no_octets() {
        let long = vec![0; 65_536];
        let transport_disconnect = Release {
            transport_disconnect: Some(1),
            user_data: &[0xAA],
        };
        for (spdu, error) in [
            (
                Spdu::Accept(ConnectAccept {
                    version: Some(2),
                    extended_user_data: true,
                    ..with_user_data(&[0xAA])
                }),
                EncodeError::InvalidValue,
            ),
            (
                Spdu::Accept(ConnectAccept {
                    extended_user_data: true,
                    ..ConnectAccept::default()
                }),
                EncodeError::InvalidValue,
            ),
            (
                Spdu::Refuse(Refuse {
                    transport_disconnect: Some(1),
                    reason_data: &[0xAA],
                    ..Refuse::default()
                }),
                EncodeError::InvalidValue,
            ),
            (
                Spdu::Disconnect(transport_disconnect),
                EncodeError::InvalidValue,
            ),
            (
                Spdu::NotFinished(transport_disconnect),
                EncodeError::InvalidValue,
            ),
            (
                Spdu::Connect(ConnectAccept {
                    called_ssel: Some(&long),
                    ..with_user_data(&[0xAA])
                }),
                EncodeError::ValueTooLarge,
            ),
            (
                Spdu::Connect(with_user_data(&long[..65_532])),
                EncodeError::ValueTooLarge,
            ),
        ] {
            let mut buf = vec![0; 70_000];
            let mut w = Writer::new(&mut buf);
            w.prepend(&[0xAA, 0xBB]).unwrap();
            assert_eq!(spdu.encode(&mut w), Err(error));
            assert_eq!((w.as_bytes(), w.len()), (&[0xAA, 0xBB][..], 2));
        }
    }

    #[test]
    fn encode_writes_all_octets_or_none() {
        let connect = ConnectAccept {
            protocol_options: Some(0),
            version: Some(2),
            user_requirements: Some(2),
            calling_ssel: Some(&[1, 2]),
            called_ssel: Some(&[3, 4]),
            user_data: &[0x55; 300],
            extended_user_data: false,
        };
        let refuse = Refuse {
            transport_disconnect: Some(1),
            reason: Some(2),
            reason_data: &[5, 6],
        };
        let finish = Release {
            transport_disconnect: Some(1),
            user_data: &[7, 8],
        };
        let before = [0xAA, 0xBB];
        for spdu in [
            Spdu::Connect(connect),
            Spdu::Accept(connect),
            Spdu::Refuse(refuse),
            Spdu::Finish(finish),
            Spdu::Disconnect(release(&[7, 8])),
            Spdu::NotFinished(release(&[7, 8])),
            Spdu::Abort(finish),
            Spdu::AbortAccept,
            Spdu::Data(&[9, 10]),
        ] {
            let octets = encoded(&spdu).unwrap();
            for free in 0..=octets.len() {
                let mut buf = vec![0; before.len() + free];
                let mut w = Writer::new(&mut buf);
                w.prepend(&before).unwrap();
                let result = spdu.encode(&mut w);
                if free < octets.len() {
                    assert_eq!(result, Err(EncodeError::BufferFull), "{spdu:?}, {free}");
                    assert_eq!((w.as_bytes(), w.len()), (&before[..], 2));
                } else {
                    assert_eq!(result, Ok(()));
                    assert_eq!(w.as_bytes(), [&octets[..], &before].concat());
                }
            }
        }
    }

    #[test]
    fn wrap_data_prepends_the_header() {
        let information = &DATA[4..];
        for free in 0..=DATA_HEADER.len() {
            let mut buf = vec![0; information.len() + free];
            let mut w = Writer::new(&mut buf);
            w.prepend(information).unwrap();
            let result = wrap_data(&mut w);
            if free < DATA_HEADER.len() {
                assert_eq!(result, Err(EncodeError::BufferFull), "{free}");
                assert_eq!((w.as_bytes(), w.len()), (information, information.len()));
            } else {
                assert_eq!(result, Ok(()));
                assert_eq!(w.as_bytes(), DATA);
            }
        }
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        let (in_strict, in_tolerant) = (strict(input), tolerant(input));
        assert_eq!(in_strict.1, []);
        match in_strict.0 {
            Err(DecodeError {
                kind: DecodeErrorKind::Rejected(deviation),
                ..
            }) => assert_eq!(in_tolerant.1.first(), Some(&deviation)),
            _ => assert_eq!(in_strict, in_tolerant),
        }
        for (result, _) in [in_strict, in_tolerant] {
            match result {
                Ok(spdu) => {
                    let mut buf = vec![0; input.len()];
                    let mut w = Writer::new(&mut buf);
                    spdu.encode(&mut w).unwrap();
                    assert_eq!(tolerant(w.as_bytes()).0, Ok(spdu));
                }
                Err(error) => {
                    assert_eq!(error.layer, Layer::Session);
                    assert!(error.offset < input.len().max(1));
                }
            }
        }
    }

    #[test]
    fn no_change_to_a_capture_vector_makes_the_decoder_panic() {
        for vector in [CONNECT, ACCEPT, DATA] {
            let mut input = vector.to_vec();
            for cut in 0..=input.len() {
                check(&input[..cut]);
            }
            for position in 0..input.len() {
                let original = input[position];
                for change in 1..=u8::MAX {
                    input[position] = original ^ change;
                    check(&input);
                }
                input[position] = original;
            }
        }
    }

    /// Octets that look like an SPDU, and that the decoder often accepts.
    fn arb_octets() -> impl Strategy<Value = Vec<u8>> {
        /// Returns a series of parameters, or one SPDU. Some lengths are not in the shortest form.
        fn units(
            codes: Vec<u8>,
            value: impl Strategy<Value = Vec<u8>>,
            count: RangeInclusive<usize>,
        ) -> impl Strategy<Value = Vec<u8>> {
            let one = (select(codes), value, 0..8).prop_map(|(code, value, form)| {
                if form > 0 {
                    return unit(code, &value);
                }
                let [high, low] = u16::try_from(value.len()).unwrap().to_be_bytes();
                [vec![code, 0xFF, high, low], value].concat()
            });
            vec(one, count).prop_map(|units| units.concat())
        }

        let value = prop_oneof![vec(any::<u8>(), 0..=2), vec(any::<u8>(), 0..=20)].boxed();
        let members = units(vec![9, 10, 11, 12, 19, 21, 22, 123], value.clone(), 0..=3);
        let parameters = (
            units(vec![1, 5], members, 0..=2),
            units(
                vec![16, 17, 20, 22, 25, 49, 50, 51, 52, 60, 123, 193, 194],
                value,
                0..=4,
            ),
        )
            .prop_map(|(groups, parameters)| [groups, parameters].concat());
        let rest = prop_oneof![9 => Just(vec![]), 1 => vec(any::<u8>(), 0..=4)];
        (
            units(vec![NF, FN, DN, RF, CN, AC, AB, AA], parameters, 1..=1),
            rest,
        )
            .prop_map(|(spdu, rest)| [spdu, rest].concat())
    }

    proptest! {
        #[test]
        fn no_input_makes_the_decoder_panic(
            input in prop_oneof![vec(any::<u8>(), 0..=512), arb_octets()],
        ) {
            check(&input);
        }

        #[test]
        fn an_encoded_spdu_decodes_to_the_same_spdu(
            variant in 0..9,
            octets in any::<[Option<u8>; 3]>(),
            user_requirements in any::<Option<u16>>(),
            calling_ssel in option::of(vec(any::<u8>(), 1..=16)),
            called_ssel in option::of(vec(any::<u8>(), 1..=16)),
            user_data in prop_oneof![Just(vec![]), vec(any::<u8>(), 1..=512)],
            extended_user_data in option::of(vec(any::<u8>(), 0..=1_000)),
            reason in option::of((any::<u8>(), vec(any::<u8>(), 0..=300))),
            information in vec(any::<u8>(), 1..=600),
        ) {
            let [transport_disconnect, protocol_options, version] = octets;
            let accept = ConnectAccept {
                protocol_options,
                version,
                user_requirements,
                calling_ssel: calling_ssel.as_deref(),
                called_ssel: called_ssel.as_deref(),
                user_data: &user_data,
                extended_user_data: false,
            };
            let connect = match &extended_user_data {
                Some(user_data) => ConnectAccept {
                    user_data,
                    extended_user_data: true,
                    ..accept
                },
                None => accept,
            };
            let refuse = Refuse {
                transport_disconnect,
                reason: reason.as_ref().map(|(code, _)| *code),
                reason_data: reason.as_ref().map_or(&[], |(_, data)| data),
            };
            let with_disconnect = Release {
                transport_disconnect,
                user_data: &user_data,
            };
            let spdu = match variant {
                0 => Spdu::Connect(connect),
                1 => Spdu::Accept(accept),
                2 => Spdu::Refuse(refuse),
                3 => Spdu::Finish(with_disconnect),
                4 => Spdu::Disconnect(release(&user_data)),
                5 => Spdu::NotFinished(release(&user_data)),
                6 => Spdu::Abort(with_disconnect),
                7 => Spdu::AbortAccept,
                _ => Spdu::Data(&information),
            };
            let input = encoded(&spdu).unwrap();
            prop_assert_eq!(strict(&input), (Ok(spdu), vec![]));
        }
    }
}
