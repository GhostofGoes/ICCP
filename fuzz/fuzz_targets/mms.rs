// SPDX-License-Identifier: GPL-3.0-or-later

//! Decodes an MMS PDU, and visits each item in its views, down to each value. A PDU that decodes
//! must also encode, and decode again to the same value. The same applies to each item, except an
//! object identifier. If a name of an item is not standard, the function that makes a view of the
//! item must report a deviation.
//!
//! The first octet of the input selects the mode: even is strict, and odd is tolerant.

#![no_main]

use std::fmt::Debug;

use libfuzzer_sys::fuzz_target;
use tase2::ber::Writer;
use tase2::dialect::{DecodeCtx, Deviation, Mode};
use tase2::error::{DecodeError, EncodeError};
use tase2::limits::Limits;
use tase2::mms::data::Data;
use tase2::mms::name::{Identifier, ObjectName};
use tase2::mms::object_services::{Identifiers, ObjectNames};
use tase2::mms::read_write::{WriteResult, WriteResults};
use tase2::mms::service::{Request, Response, UnconfirmedService};
use tase2::mms::types::{Component, Components, TypeRef, TypeSpecification};
use tase2::mms::variable::{
    AccessResult, AccessResults, VariableAccess, VariableEntry, VariableList, VariableSpecification,
};
use tase2::mms::{self, Pdu};

fuzz_target!(|data: &[u8]| {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    let mode = if selector % 2 == 0 {
        Mode::Strict
    } else {
        Mode::Tolerant
    };
    let (Ok(pdu), deviations) = decode(mode, input, mms::decode) else {
        return;
    };
    let first = First {
        deviations,
        // Larger than the input: the encoder always writes the scope of a delete request.
        space: input.len() * 2 + 64,
    };
    first.round_trip(pdu, Pdu::encode, |octets, ctx| {
        Ok(mms::decode(octets, ctx)? == pdu)
    });
    visit_pdu(&first, &pdu);
});

fn decode<'a, T>(
    mode: Mode,
    input: &'a [u8],
    decoder: impl Fn(&'a [u8], &mut DecodeCtx<'_>) -> Result<T, DecodeError>,
) -> (Result<T, DecodeError>, Vec<Deviation>) {
    let (limits, mut deviations) = (Limits::default(), Vec::new());
    let result = decoder(input, &mut DecodeCtx::new(mode, &limits, &mut deviations));
    // A guard: the strict mode turns each deviation into an error, so this cannot fail today.
    assert!(mode == Mode::Tolerant || deviations.is_empty());
    (result, deviations)
}

/// The result of the first decode of the PDU.
struct First {
    deviations: Vec<Deviation>,
    /// The size of a buffer that can hold the encoded PDU, or one of its items.
    space: usize,
}

impl First {
    /// Encodes a value, and decodes it again. `is_same` decodes the octets, and compares the result
    /// with the value.
    fn round_trip<T: Debug>(
        &self,
        value: T,
        encode: fn(&T, &mut Writer<'_>) -> Result<(), EncodeError>,
        is_same: impl Fn(&[u8], &mut DecodeCtx<'_>) -> Result<bool, DecodeError>,
    ) -> Vec<Deviation> {
        let mut buf = vec![0; self.space];
        let mut writer = Writer::new(&mut buf);
        encode(&value, &mut writer).unwrap();
        let octets = writer.as_bytes();
        let (again, deviations) = decode(Mode::Tolerant, octets, &is_same);
        assert_eq!(again, Ok(true), "{value:?} gives {octets:02X?}");
        // A name, the items of a list, and a nested type keep their deviations. The encoder adds
        // none. `any` continues after the last match, so the order must also be the same.
        let mut rest = self.deviations.iter();
        let adds_none = deviations.iter().all(|kept| rest.any(|seen| seen == kept));
        assert!(adds_none, "{:?}, then {deviations:?}", self.deviations);
        let (in_strict, _) = decode(Mode::Strict, octets, &is_same);
        assert_eq!(in_strict.ok(), deviations.is_empty().then_some(true));
        deviations
    }
}

/// Asserts that a name that is not standard has a deviation.
fn assert_reported(deviations: &[Deviation], name: &ObjectName<'_>) {
    let is_standard = match name {
        ObjectName::VmdSpecific(name) | ObjectName::AaSpecific(name) => name.is_standard(),
        ObjectName::DomainSpecific { domain, item } => domain.is_standard() && item.is_standard(),
    };
    assert!(is_standard || !deviations.is_empty(), "{name:?}");
}

fn visit_pdu(first: &First, pdu: &Pdu<'_>) {
    match pdu {
        Pdu::ConfirmedRequest(request) => visit_request(first, &request.service),
        Pdu::ConfirmedResponse(response) => visit_response(first, &response.service),
        Pdu::Unconfirmed(unconfirmed) => {
            if let UnconfirmedService::InformationReport(report) = &unconfirmed.service {
                visit_access(first, &report.access);
                visit_results(first, &report.results);
            }
        }
        _ => {}
    }
}

fn visit_request(first: &First, request: &Request<'_>) {
    match request {
        Request::Read(read) => visit_access(first, &read.access),
        Request::Write(write) => {
            visit_access(first, &write.access);
            visit(write.data.iter(), write.data.len(), |data| {
                visit_data(first, data)
            });
        }
        Request::DefineNamedVariableList(define) => visit_variables(first, &define.variables),
        Request::DeleteNamedVariableList(delete) => {
            if let Some(names) = &delete.names {
                visit(names.iter(), names.len(), |name| {
                    let reported = first.round_trip(name, ObjectName::encode, |octets, ctx| {
                        Ok(ObjectNames::from_encoded(octets, ctx)?.iter().eq([name]))
                    });
                    assert_reported(&reported, &name);
                });
            }
        }
        _ => {}
    }
}

fn visit_response(first: &First, response: &Response<'_>) {
    match response {
        Response::GetNameList(list) => {
            visit(list.identifiers.iter(), list.identifiers.len(), |name| {
                let reported = first.round_trip(name, Identifier::encode, |octets, ctx| {
                    Ok(Identifiers::from_encoded(octets, ctx)?.iter().eq([name]))
                });
                assert_eq!(reported.is_empty(), name.is_standard(), "{name:?}");
            });
        }
        Response::Identify(identify) => {
            if let Some(syntaxes) = &identify.abstract_syntaxes {
                visit(syntaxes.iter(), syntaxes.len(), |oid| {
                    oid.arcs().for_each(drop);
                });
            }
        }
        Response::Read(read) => {
            if let Some(access) = &read.access {
                visit_access(first, access);
            }
            visit_results(first, &read.results);
        }
        Response::Write(write) => {
            visit(write.results.iter(), write.results.len(), |result| {
                first.round_trip(result, WriteResult::encode, |octets, ctx| {
                    Ok(WriteResults::from_encoded(octets, ctx)?.iter().eq([result]))
                });
            });
        }
        Response::GetVariableAccessAttributes(attributes) => {
            visit_type(first, attributes.type_specification);
        }
        Response::GetNamedVariableListAttributes(list) => visit_variables(first, &list.variables),
        _ => {}
    }
}

fn visit_access(first: &First, access: &VariableAccess<'_>) {
    if let VariableAccess::Variables(variables) = access {
        visit_variables(first, variables);
    }
}

fn visit_variables(first: &First, variables: &VariableList<'_>) {
    visit(variables.iter(), variables.len(), |entry| {
        let reported = first.round_trip(entry, VariableEntry::encode, |octets, ctx| {
            Ok(VariableList::from_encoded(octets, ctx)?.iter().eq([entry]))
        });
        if let VariableSpecification::Name(name) = &entry.variable {
            assert_reported(&reported, name);
        }
    });
}

fn visit_results(first: &First, results: &AccessResults<'_>) {
    visit(results.iter(), results.len(), |result| {
        first.round_trip(result, AccessResult::encode, |octets, ctx| {
            Ok(AccessResults::from_encoded(octets, ctx)?
                .iter()
                .eq([result]))
        });
        if let AccessResult::Success(data) = result {
            visit_data(first, data);
        }
    });
}

fn visit_data(first: &First, data: Data<'_>) {
    first.round_trip(data, Data::encode, |octets, ctx| {
        Ok(Data::decode(octets, ctx)? == data)
    });
    match data {
        Data::Array(values) | Data::Structure(values) => {
            visit(values.iter(), values.len(), |value| {
                visit_data(first, value)
            });
        }
        Data::ObjectIdentifier(oid) => oid.arcs().for_each(drop),
        _ => {}
    }
}

fn visit_type(first: &First, ty: TypeSpecification<'_>) {
    let reported = first.round_trip(ty, TypeSpecification::encode, |octets, ctx| {
        Ok(TypeRef::from_encoded(octets, ctx)?.get() == ty)
    });
    match ty {
        TypeSpecification::TypeName(name) => assert_reported(&reported, &name),
        TypeSpecification::Array { element, .. } => visit_nested_type(first, element),
        TypeSpecification::Structure { components, .. } => {
            visit(components.iter(), components.len(), |component| {
                let reported = first.round_trip(component, Component::encode, |octets, ctx| {
                    Ok(Components::from_encoded(octets, ctx)?
                        .iter()
                        .eq([component]))
                });
                if let Some(name) = component.name {
                    assert!(name.is_standard() || !reported.is_empty(), "{name:?}");
                }
                visit_nested_type(first, component.ty);
            });
        }
        _ => {}
    }
}

fn visit_nested_type(first: &First, nested: TypeRef<'_>) {
    let ty = nested.get();
    if ty == TypeSpecification::Boolean {
        // `get` also gives this type if its octets do not decode, so examine the tag of the octets.
        let mut buf = [0; 16];
        let mut writer = Writer::new(&mut buf);
        Component::new(None, nested).encode(&mut writer).unwrap();
        assert_eq!(writer.as_bytes()[4], 0x83);
    }
    visit_type(first, ty);
}

/// Visits each item of a view. An item that does not decode again ends the view too early.
fn visit<T>(items: impl Iterator<Item = T>, len: usize, mut visit_item: impl FnMut(T)) {
    let mut count = 0;
    for item in items {
        visit_item(item);
        count += 1;
    }
    assert_eq!(count, len);
}
