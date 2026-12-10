//! Windows x64 receiver and primary/secondary vptr tracking. See [`ValueOrigin`].
use crate::{
    Address, FunctionEntry, InstructionSite, MatchContext, ValueOrigin, VtableCall, disassembly,
};
use iced_x86::{
    FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};
use patternsleuth::resolvers::{ResolveError, Result};
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
};

// Value identity is separate from its description. Two evaluations of the same
// load create distinct allocations; register copies share one allocation.
struct Value {
    origin: ValueOrigin,
    size: usize,
    loaded_from: Option<(Weak<Value>, i64)>,
    // For a second dereference, retain the first load's receiver identity even
    // if the register holding the intermediate table is subsequently clobbered.
    base_load: Option<(Weak<Value>, i64)>,
}
impl Value {
    fn new(origin: ValueOrigin) -> Arc<Self> {
        Arc::new(Self {
            origin,
            size: 1,
            loaded_from: None,
            base_load: None,
        })
    }
}

/// Register facts for one forward path starting at a Windows x64 function entry.
/// Clone at branches. Call `observe` once for each instruction in execution order.
/// A walker that skips visited IPs must also check or merge incoming facts at joins.
#[derive(Clone)]
pub struct VtableCallTracker {
    regs: [Option<Arc<Value>>; 16],
}
impl Default for VtableCallTracker {
    fn default() -> Self {
        Self {
            regs: std::array::from_fn(|i| {
                Some(Value::new(ValueOrigin::EntryRegister(
                    Register::RAX + i as u32,
                )))
            }),
        }
    }
}
impl VtableCallTracker {
    fn get(&self, reg: Register) -> Option<&Arc<Value>> {
        if reg.is_gpr64() {
            self.regs[reg.number()].as_ref()
        } else {
            None
        }
    }
    /// Source of a 64-bit register before the next instruction, when known.
    pub fn origin(&self, reg: Register) -> Option<&ValueOrigin> {
        self.get(reg).map(|v| &v.origin)
    }

    fn memory(&self, op: &Instruction, load: bool) -> Arc<Value> {
        if op.segment_prefix() != Register::None {
            return Value::new(ValueOrigin::Unclassified);
        }
        if op.is_ip_rel_memory_operand() {
            let slot = Address(op.ip_rel_memory_address());
            return Value::new(if load {
                ValueOrigin::GlobalLoad { slot }
            } else {
                ValueOrigin::ImageAddress(slot)
            });
        }
        // A 32-bit address calculation truncates the input registers. It cannot
        // establish identity with the full 64-bit object passed in RCX.
        let base = op.memory_base();
        let index = op.memory_index();
        if [base, index]
            .iter()
            .any(|reg| *reg != Register::None && !reg.is_gpr64())
        {
            return Value::new(ValueOrigin::Unclassified);
        }
        let displacement = op.memory_displacement64() as i64;
        let field_base = self.get(base).filter(|_| load && index == Register::None);
        let size = 2 + [base, index]
            .into_iter()
            .filter_map(|reg| self.get(reg))
            .map(|v| v.size)
            .sum::<usize>();
        // Bound recursive provenance copies independently of the identity used for call matching.
        const MAX_ORIGIN_SIZE: usize = 64;
        let origin = if size > MAX_ORIGIN_SIZE {
            ValueOrigin::Unclassified
        } else if let Some(object) = field_base {
            ValueOrigin::FieldLoad {
                base: Box::new(object.origin.clone()),
                byte_offset: displacement,
            }
        } else {
            let operand = |reg| {
                (reg != Register::None).then(|| {
                    Box::new(
                        self.origin(reg)
                            .cloned()
                            .unwrap_or(ValueOrigin::Unclassified),
                    )
                })
            };
            let address = ValueOrigin::AddressExpression {
                base: operand(base),
                index: operand(index),
                scale: op.memory_index_scale() as u8,
                displacement,
            };
            if load {
                ValueOrigin::Load {
                    address: Box::new(address),
                }
            } else {
                address
            }
        };
        Arc::new(Value {
            origin,
            size: size.min(MAX_ORIGIN_SIZE + 1),
            loaded_from: field_base.map(|v| (Arc::downgrade(v), displacement)),
            base_load: field_base.and_then(|v| v.loaded_from.clone()),
        })
    }

    fn candidate(&self, op: &Instruction) -> Option<VtableCall> {
        if !op.is_call_near_indirect() {
            return None;
        }
        let ((source, vptr), slot) = match op.op0_kind() {
            OpKind::Memory
                if op.memory_index() == Register::None && op.segment_prefix() == Register::None =>
            {
                (
                    self.get(op.memory_base())?.loaded_from.as_ref()?,
                    op.memory_displacement64(),
                )
            }
            OpKind::Register => {
                let entry = self.get(op.op0_register())?;
                (
                    entry.base_load.as_ref()?,
                    entry.loaded_from.as_ref()?.1 as u64,
                )
            }
            _ => return None,
        };
        if slot > i32::MAX as u64 || !slot.is_multiple_of(8) {
            return None;
        }
        let object = self.get(Register::RCX)?;
        std::ptr::eq(Arc::as_ptr(object), source.as_ptr()).then(|| VtableCall {
            site: InstructionSite(op.ip()),
            vptr_byte_offset: *vptr,
            slot_byte_offset: slot as usize,
            object_instance_origin: object.origin.clone(),
        })
    }

    /// Classify the call (if any), then apply this instruction's register writes.
    pub fn observe(
        &mut self,
        op: &Instruction,
        info: &mut InstructionInfoFactory,
    ) -> Option<VtableCall> {
        let flow = op.flow_control();
        if matches!(flow, FlowControl::Call | FlowControl::IndirectCall) {
            let candidate = self.candidate(op);
            for r in [
                Register::RCX,
                Register::RDX,
                Register::R8,
                Register::R9,
                Register::R10,
                Register::R11,
            ] {
                self.regs[r.number()] = None;
            }
            self.regs[Register::RAX.number()] = Some(Value::new(ValueOrigin::CallReturn {
                site: InstructionSite(op.ip()),
                target: op.is_call_near().then(|| Address(op.near_branch_target())),
            }));
            return candidate;
        }
        let dest = op.op0_register();
        let mut value = if dest.is_gpr64() {
            match (op.mnemonic(), op.op1_kind()) {
                (Mnemonic::Mov, OpKind::Register) => self.get(op.op1_register()).cloned(),
                (Mnemonic::Mov, OpKind::Memory) => Some(self.memory(op, true)),
                (Mnemonic::Lea, OpKind::Memory) => Some(self.memory(op, false)),
                _ => None,
            }
        } else {
            None
        };
        for used in info.info(op).used_registers() {
            let r = used.register().full_register();
            if r.is_gpr64()
                && matches!(
                    used.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                )
            {
                let written = if r == dest { value.take() } else { None };
                self.regs[r.number()] =
                    Some(written.unwrap_or_else(|| Value::new(ValueOrigin::Unclassified)));
            }
        }
        None
    }
    fn merge(&mut self, other: &Self) {
        for (current, incoming) in self.regs.iter_mut().zip(&other.regs) {
            if !current
                .as_ref()
                .zip(incoming.as_ref())
                .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
            {
                *current = None;
            }
        }
    }
}

pub(crate) fn calls(ctx: MatchContext<'_, '_>, root: FunctionEntry) -> Result<Vec<VtableCall>> {
    if ctx.bounds().is_some_and(|r| !r.contains(&root.start)) {
        return Ok(vec![]);
    }
    let mut ops = disassembly::collect(ctx, root, &|_| false)?;
    ops.sort_unstable_by_key(Instruction::ip);
    if ops.windows(2).any(|p| p[0].next_ip() > p[1].ip()) {
        return Err(ResolveError::new_msg(
            "overlapping vtable-call instructions",
        ));
    }
    let mut incoming = HashMap::from([(root.start, VtableCallTracker::default())]);
    let mut result = Vec::new();
    let mut info = InstructionInfoFactory::new();
    for op in ops {
        let Some(mut state) = incoming.remove(&op.ip()) else {
            continue;
        };
        if let Some(call) = state.observe(&op, &mut info) {
            result.push(call);
        }
        let mut edge = |ip| {
            incoming
                .entry(ip)
                .and_modify(|s| s.merge(&state))
                .or_insert_with(|| state.clone());
        };
        match op.flow_control() {
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                if op.near_branch_target() <= op.ip() {
                    return Err(ResolveError::new_msg(
                        "backward branch in vtable-call analysis",
                    ));
                }
                edge(op.near_branch_target());
                if op.flow_control() == FlowControl::ConditionalBranch {
                    edge(op.next_ip());
                }
            }
            FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => edge(op.next_ip()),
            FlowControl::Return => (),
            _ => {
                return Err(ResolveError::new_msg(
                    "unsupported vtable-call control flow",
                ));
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};
    use test_case::test_case;

    fn indexed_address() -> ValueOrigin {
        ValueOrigin::AddressExpression {
            base: Some(Box::new(ValueOrigin::EntryRegister(Register::RSI))),
            index: Some(Box::new(ValueOrigin::EntryRegister(Register::RDI))),
            scale: 8,
            displacement: 16,
        }
    }

    #[test_case(&[0x48, 0x8d, 0x4c, 0xfe, 16], indexed_address(); "indexed address")]
    #[test_case(&[0x48, 0x8b, 0x4c, 0xfe, 16], ValueOrigin::Load { address: Box::new(indexed_address()) }; "indexed load")]
    #[test_case(&[0x48, 0x8b, 0x4e, 8], ValueOrigin::FieldLoad { base: Box::new(ValueOrigin::EntryRegister(Register::RSI)), byte_offset: 8 }; "field load")]
    #[test_case(&[0x48, 0x8b, 0x0d, 0, 0, 0, 0], ValueOrigin::GlobalLoad { slot: Address(0x1007) }; "global load")]
    #[test_case(&[0x48, 0x8d, 0x0d, 0, 0, 0, 0], ValueOrigin::ImageAddress(Address(0x1007)); "image address")]
    #[test_case(&[0x48, 0x31, 0xd1], ValueOrigin::Unclassified; "unsupported arithmetic")]
    fn rcx_origin(bytes: &[u8], expected: ValueOrigin) {
        assert_eq!(
            after_instruction(bytes).origin(Register::RCX),
            Some(&expected)
        );
    }

    #[test_case(&[0xe8, 0, 0, 0, 0], Some(Address(0x1005)); "direct")]
    #[test_case(&[0xff, 0xd2], None; "indirect")]
    fn call_return_origin(bytes: &[u8], target: Option<Address>) {
        assert_eq!(
            after_instruction(bytes).origin(Register::RAX),
            Some(&ValueOrigin::CallReturn {
                site: InstructionSite(0x1000),
                target
            })
        );
    }

    fn after_instruction(bytes: &[u8]) -> VtableCallTracker {
        let mut tracker = VtableCallTracker::default();
        let op = Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE).decode();
        tracker.observe(&op, &mut InstructionInfoFactory::new());
        tracker
    }
}
