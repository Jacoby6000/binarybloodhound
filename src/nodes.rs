/// A known address, not necessarily a function entry or instruction site.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Address(pub u64);

/// An instruction's address.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InstructionSite(pub u64);

/// Direct x86-64 rel32 transfer encodings supported by `Matcher::callers_via`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CallerOpcode {
    CallRel32,
    JmpRel32,
}

/// Root-function metadata. The end address is exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FunctionEntry {
    pub start: u64,
    pub end: u64,
    pub unwind: Option<u64>,
}

impl FunctionEntry {
    pub fn size(&self) -> u64 {
        self.end - self.start
    }

    pub(crate) fn checked_range(&self) -> patternsleuth::resolvers::Result<std::ops::Range<u64>> {
        if self.end < self.start {
            return Err(patternsleuth::resolvers::ResolveError::new_msg(format!(
                "invalid function range: {:#x}..{:#x}",
                self.start, self.end
            )));
        }
        Ok(self.start..self.end)
    }
}

/// A direct near-call instruction and its destination. Targets are not normalized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Call {
    pub site: InstructionSite,
    pub target: Address,
}

/// A candidate virtual call on the object from which the table was loaded.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VtableCall {
    pub site: InstructionSite,
    /// Byte displacement from the object to the table pointer.
    pub vptr_byte_offset: i64,
    /// Byte displacement within the table, not a slot index.
    pub slot_byte_offset: usize,
    pub object_instance_origin: ValueOrigin,
}

/// Provenance of a Windows x64 register value, not a runtime pointer or type proof.
/// Register copies preserve the original source. `CallReturn` identifies the producing
/// callsite even when an indirect call's target is unknown. `GlobalLoad` describes the
/// storage slot: it does not imply the pointee is statically allocated. `FieldLoad` and
/// `Load` read memory; `ImageAddress` and `AddressExpression` do not. The latter can
/// recursively describe a runtime index as well as a base pointer.
///
/// There is no representation for general arithmetic (e.g., XOR or bit masks), branch
/// predicates, conditional alternatives, stack spill/reload identity, or allocation type.
/// Unsupported writes and oversized expressions use `Unclassified`. Conflicting incoming
/// values at a join lose identity. Two loads from the same location need not return the
/// same object: equal origins, including `Unclassified`, never establish pointer equality.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ValueOrigin {
    EntryRegister(iced_x86::Register),
    CallReturn {
        site: InstructionSite,
        target: Option<Address>,
    },
    /// The value read from an image address, not the address itself.
    GlobalLoad {
        slot: Address,
    },
    FieldLoad {
        base: Box<ValueOrigin>,
        byte_offset: i64,
    },
    /// The value read from a computed address.
    Load {
        address: Box<ValueOrigin>,
    },
    /// The computed address `base + index * scale + displacement`, without a memory read.
    /// An absent base or index contributes zero; `scale` applies only to a present index.
    AddressExpression {
        base: Option<Box<ValueOrigin>>,
        index: Option<Box<ValueOrigin>>,
        scale: u8,
        displacement: i64,
    },
    /// An address used directly, without a load.
    ImageAddress(Address),
    Unclassified,
}

pub trait HasAddress {
    fn address(&self) -> u64;
}

impl HasAddress for u64 {
    fn address(&self) -> u64 {
        *self
    }
}

impl HasAddress for Address {
    fn address(&self) -> u64 {
        self.0
    }
}

impl HasAddress for InstructionSite {
    fn address(&self) -> u64 {
        self.0
    }
}

impl HasAddress for FunctionEntry {
    fn address(&self) -> u64 {
        self.start
    }
}

#[cfg(test)]
mod tests {
    use super::FunctionEntry;

    #[test]
    fn checked_function_ranges_allow_empty_ranges() {
        for (start, end) in [(0x1000, 0x1000), (0x1000, 0x1010)] {
            let function = FunctionEntry {
                start,
                end,
                unwind: None,
            };

            assert_eq!(function.checked_range().unwrap(), start..end);
        }
    }

    #[test]
    fn checked_function_ranges_reject_reversed_bounds() {
        let function = FunctionEntry {
            start: 0x1010,
            end: 0x1000,
            unwind: None,
        };

        assert_eq!(
            function.checked_range().unwrap_err().to_string(),
            "invalid function range: 0x1010..0x1000"
        );
    }
}
