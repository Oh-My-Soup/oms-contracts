//! Checks of the native call IDs in one batch of host-owned tool calls (RFC-0001 B4, Scenario 2).

use std::{collections::HashMap, fmt};

use oms_contracts::{ContractError, LogicalCallId, ProviderCallId};

/// Classification of a B4 malformed native correlation failure, for APIs that identify each tool
/// call by one required native ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MalformedCorrelationKind {
    /// Host-owned function call omitted or sent an empty/whitespace native call ID.
    MissingOrEmptyCallId,
    /// Two or more host-owned function calls in the same batch shared a native call ID.
    DuplicateCallId,
    /// Streamed data for the same tool call supplied conflicting non-empty native call IDs.
    ConflictingCallId,
}

impl fmt::Display for MalformedCorrelationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOrEmptyCallId => f.write_str("missing_or_empty_call_id"),
            Self::DuplicateCallId => f.write_str("duplicate_call_id"),
            Self::ConflictingCallId => f.write_str("conflicting_call_id"),
        }
    }
}

/// A host-owned tool call as the provider sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeCall<'a> {
    pub logical_call_id: LogicalCallId,
    pub native_call_id: Option<&'a str>,
    pub tool_name: &'a str,
}

/// Reason for rejecting a batch of tool calls before execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeCallIdFault<'a> {
    /// The call has no native ID, or an empty or blank one.
    MissingOrEmpty { call: NativeCall<'a> },
    /// The trimmed native ID does not meet the rules of [`ProviderCallId`].
    Invalid {
        call: NativeCall<'a>,
        native_call_id: &'a str,
        error: ContractError,
    },
    /// Several calls have the same trimmed native ID.
    Duplicate {
        native_call_id: &'a str,
        logical_call_ids: Vec<LogicalCallId>,
    },
}

/// Check that each call has a valid native ID of its own.
///
/// The first missing or invalid ID is reported before any duplicate. Of several duplicates, the
/// one that appears first is reported.
pub fn check_native_call_ids<'a>(
    calls: impl IntoIterator<Item = NativeCall<'a>>,
) -> Result<(), NativeCallIdFault<'a>> {
    let mut calls_by_native_id: Vec<(&'a str, Vec<LogicalCallId>)> = Vec::new();
    let mut position_by_native_id: HashMap<&'a str, usize> = HashMap::new();

    for call in calls {
        let Some(native_call_id) = call
            .native_call_id
            .map(str::trim)
            .filter(|native_id| !native_id.is_empty())
        else {
            return Err(NativeCallIdFault::MissingOrEmpty { call });
        };
        if let Err(error) = ProviderCallId::new(native_call_id) {
            return Err(NativeCallIdFault::Invalid {
                call,
                native_call_id,
                error,
            });
        }

        let position = *position_by_native_id
            .entry(native_call_id)
            .or_insert(calls_by_native_id.len());
        if let Some((_, logical_call_ids)) = calls_by_native_id.get_mut(position) {
            logical_call_ids.push(call.logical_call_id);
        } else {
            calls_by_native_id.push((native_call_id, vec![call.logical_call_id]));
        }
    }

    calls_by_native_id
        .into_iter()
        .find(|(_, logical_call_ids)| logical_call_ids.len() > 1)
        .map_or(Ok(()), |(native_call_id, logical_call_ids)| {
            Err(NativeCallIdFault::Duplicate {
                native_call_id,
                logical_call_ids,
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check<'a>(native_ids: &[Option<&'a str>]) -> Result<(), NativeCallIdFault<'a>> {
        check_native_call_ids((1..).zip(native_ids).map(|(number, native_id)| NativeCall {
            logical_call_id: LogicalCallId::new(number),
            native_call_id: *native_id,
            tool_name: "read_file",
        }))
    }

    #[test]
    fn distinct_ids_pass() {
        assert_eq!(check(&[]), Ok(()));
        assert_eq!(check(&[Some("call_1"), Some("call_2")]), Ok(()));
    }

    #[test]
    fn a_missing_id_is_reported_before_duplicates() {
        for missing in [None, Some(""), Some(" \t")] {
            assert_eq!(
                check(&[Some("call_1"), Some("call_1"), missing]),
                Err(NativeCallIdFault::MissingOrEmpty {
                    call: NativeCall {
                        logical_call_id: LogicalCallId::new(3),
                        native_call_id: missing,
                        tool_name: "read_file",
                    }
                })
            );
        }
        assert!(matches!(
            check(&[Some(" call\0 ")]),
            Err(NativeCallIdFault::Invalid {
                native_call_id: "call\0",
                ..
            })
        ));
    }

    #[test]
    fn the_first_duplicate_is_reported_with_all_its_calls() {
        assert_eq!(
            check(&[
                Some("call_1"),
                Some("call_2"),
                Some("call_3"),
                Some("call_3"),
                Some(" call_2 "),
                Some("call_2"),
            ]),
            Err(NativeCallIdFault::Duplicate {
                native_call_id: "call_2",
                logical_call_ids: vec![
                    LogicalCallId::new(2),
                    LogicalCallId::new(5),
                    LogicalCallId::new(6)
                ],
            })
        );
    }
}
