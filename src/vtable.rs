//! Windows x64 receiver and primary/secondary vptr tracking. See [`ValueOrigin`].
use crate::{
    Address, FunctionEntry, InstructionSite, MatchContext, ValueOrigin, VtableCall, disassembly,
};
use iced_x86::{
    FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};
use patternsleuth::resolvers::{ResolveError, Result};
use std::{collections::BTreeMap, sync::Arc};

// Value identity is separate from its description. Two evaluations of the same
// load create distinct allocations; register copies share one allocation.
struct Value {
    origin: ValueOrigin,
    size: usize,
    loaded_from: Option<(std::sync::Weak<Value>, i64)>,
}
impl Value {
    fn new(origin: ValueOrigin) -> Arc<Self> {
        Arc::new(Self {
            origin,
            size: 1,
            loaded_from: None,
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
                    Register::values().nth(Register::RAX as usize + i).unwrap(),
                )))
            }),
        }
    }
}
impl VtableCallTracker {
    fn get(&self, reg: Register) -> Option<&Arc<Value>> {
        reg.is_gpr64()
            .then(|| self.regs[reg.number()].as_ref())
            .flatten()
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
        let base = self.get(op.memory_base());
        let index = self.get(op.memory_index());
        let offset = op.memory_displacement64() as i64;
        let size = 2 + base.map_or(0, |v| v.size) + index.map_or(0, |v| v.size);
        let direct_field = load && op.memory_index() == Register::None && base.is_some();
        let loaded_from = if direct_field {
            base.map(|v| (Arc::downgrade(v), offset))
        } else {
            None
        };
        let origin = if size > 64
            || (!op.memory_base().is_gpr64() && op.memory_base() != Register::None)
            || (!op.memory_index().is_gpr64() && op.memory_index() != Register::None)
        {
            ValueOrigin::Unclassified
        } else if let Some(obj) = base.filter(|_| direct_field) {
            ValueOrigin::FieldLoad {
                base: Box::new(obj.origin.clone()),
                byte_offset: offset,
            }
        } else {
            let operand = |r| {
                (r != Register::None)
                    .then(|| Box::new(self.origin(r).cloned().unwrap_or(ValueOrigin::Unclassified)))
            };
            let address = ValueOrigin::AddressExpression {
                base: operand(op.memory_base()),
                index: operand(op.memory_index()),
                scale: op.memory_index_scale() as u8,
                displacement: offset,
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
            size: size.min(65),
            loaded_from,
        })
    }

    fn candidate(&self, op: &Instruction) -> Option<VtableCall> {
        if op.op0_kind() != OpKind::Memory
            || op.memory_index() != Register::None
            || op.segment_prefix() != Register::None
        {
            return None;
        }
        let slot = op.memory_displacement64();
        if slot > i32::MAX as u64 || !slot.is_multiple_of(8) {
            return None;
        }
        let object = self.get(Register::RCX)?;
        let (source, vptr) = self.get(op.memory_base())?.loaded_from.as_ref()?;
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
            let candidate = (flow == FlowControl::IndirectCall)
                .then(|| self.candidate(op))
                .flatten();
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
        let value = if dest.is_gpr64() {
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
                self.regs[r.number()] = Some(Value::new(ValueOrigin::Unclassified));
            }
        }
        if let Some(v) = value {
            self.regs[dest.number()] = Some(v);
        }
        None
    }
    fn merge(&mut self, other: &Self) {
        for (a, b) in self.regs.iter_mut().zip(&other.regs) {
            if !matches!((a.as_ref(),b.as_ref()),(Some(x),Some(y)) if Arc::ptr_eq(x,y)) {
                *a = None;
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
    let mut incoming = BTreeMap::from([(root.start, VtableCallTracker::default())]);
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
    #[test]
    fn origins_distinguish_loads_addresses_and_calls() {
        let entry = |r| Box::new(ValueOrigin::EntryRegister(r));
        let indexed = ValueOrigin::AddressExpression {
            base: Some(entry(Register::RSI)),
            index: Some(entry(Register::RDI)),
            scale: 8,
            displacement: 16,
        };
        for (producer, expected) in [
            (vec![0x48, 0x8d, 0x4c, 0xfe, 16], indexed.clone()),
            (
                vec![0x48, 0x8b, 0x4c, 0xfe, 16],
                ValueOrigin::Load {
                    address: Box::new(indexed),
                },
            ),
            (
                vec![0x48, 0x8b, 0x4e, 8],
                ValueOrigin::FieldLoad {
                    base: entry(Register::RSI),
                    byte_offset: 8,
                },
            ),
            (
                vec![0x48, 0x8b, 0x0d, 0, 0, 0, 0],
                ValueOrigin::GlobalLoad {
                    slot: Address(0x1007),
                },
            ),
            (
                vec![0x48, 0x8d, 0x0d, 0, 0, 0, 0],
                ValueOrigin::ImageAddress(Address(0x1007)),
            ),
            (
                vec![0xe8, 0, 0, 0, 0, 0x48, 0x89, 0xc1],
                ValueOrigin::CallReturn {
                    site: InstructionSite(0x1000),
                    target: Some(Address(0x1005)),
                },
            ),
            (
                vec![0xff, 0xd2, 0x48, 0x89, 0xc1],
                ValueOrigin::CallReturn {
                    site: InstructionSite(0x1000),
                    target: None,
                },
            ),
            (vec![0x48, 0x31, 0xd1], ValueOrigin::Unclassified),
        ] {
            let mut bytes = producer;
            bytes.extend_from_slice(&[0x48, 0x8b, 0x01, 0xff, 0x50, 8]);
            let mut tracker = VtableCallTracker::default();
            let mut factory = InstructionInfoFactory::new();
            let calls: Vec<_> = Decoder::with_ip(64, &bytes, 0x1000, DecoderOptions::NONE)
                .into_iter()
                .filter_map(|op| tracker.observe(&op, &mut factory))
                .collect();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].object_instance_origin, expected);
        }
    }
}
