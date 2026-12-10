use std::collections::{BTreeSet, HashSet};

use iced_x86::{Decoder, DecoderOptions, FlowControl};
use patternsleuth::{
    MemoryAccessError, MemoryTrait, RuntimeFunction,
    image::Image,
    resolvers::{ResolveError, Result},
};

use crate::{Address, Call, CallerOpcode, FunctionEntry, InstructionSite, MatchContext};

pub(super) fn root_entry(image: &Image<'_>, address: u64) -> Result<Option<FunctionEntry>> {
    let Some(function) = root_function(image, address)? else {
        return Ok(None);
    };
    let mut entry = FunctionEntry {
        start: function.range.start,
        end: function.range.end,
        unwind: (function.unwind != 0).then_some(function.unwind),
    };
    entry.checked_range()?;
    // A single PE function can have consecutive .pdata entries with different
    // unwind programs. Include only entries chained to this same root.
    while let Some(next) = image.get_function(entry.end)? {
        if next.range.start != entry.end
            || next.range.end <= entry.end
            || root_function(image, entry.end)?.is_none_or(|root| root.range.start != entry.start)
        {
            break;
        }
        entry.end = next.range.end;
    }
    Ok(Some(entry))
}

fn root_function(
    image: &Image<'_>,
    address: u64,
) -> std::result::Result<Option<RuntimeFunction>, MemoryAccessError> {
    match &image.image_type {
        #[cfg(feature = "image-pe")]
        patternsleuth::image::ImageType::PEImage(pe) => {
            let range = &pe.exception_directory_range;
            let length = range
                .end
                .checked_sub(range.start)
                .ok_or(MemoryAccessError::MemoryOutOfBoundsError)?;
            if length == 0 {
                return Ok(None);
            }
            if length < 12 {
                return Err(MemoryAccessError::MemoryOutOfBoundsError);
            }
            let first = image
                .base_address
                .checked_add(u64::from(image.memory.u32_le(range.start)?))
                .ok_or(MemoryAccessError::MemoryOutOfBoundsError)?;
            // Upstream's inclusive search underflows on empty tables and addresses before the first entry.
            if address < first {
                return Ok(None);
            }
        }
        #[cfg(feature = "image-elf")]
        patternsleuth::image::ImageType::ElfImage(_) => {}
    }
    image.get_root_function(address)
}

pub(super) async fn callers_via(
    ctx: MatchContext<'_, '_>,
    target: u64,
    opcodes: &BTreeSet<CallerOpcode>,
) -> Result<Vec<InstructionSite>> {
    use patternsleuth::scanner::Pattern;

    let mut hits = Vec::new();
    for opcode in opcodes {
        let byte = match opcode {
            CallerOpcode::CallRel32 => "e8",
            CallerOpcode::JmpRel32 => "e9",
        };
        let pattern =
            Pattern::new(format!("{byte} X0x{target:X}")).expect("generated transfer pattern");
        hits.extend(ctx.scan(pattern).await);
    }
    let mut roots = HashSet::new();
    let mut sites = Vec::new();
    for hit in hits {
        let Some(root) = root_entry(ctx.image(), hit)? else {
            continue;
        };
        if !roots.insert(root.start) {
            continue;
        }
        // Decode from the function entry even for a scoped query: an E8 inside
        // an immediate is not a callsite. Apply the query bounds to the result.
        let full_image = MatchContext::new(ctx.native());
        let instructions = crate::disassembly::collect(full_image, root, &|op| {
            matches!(
                op.flow_control(),
                FlowControl::IndirectBranch | FlowControl::Exception | FlowControl::Interrupt
            )
        })?;
        sites.extend(
            instructions
                .iter()
                .filter(|op| {
                    let selected = match op.code() {
                        iced_x86::Code::Call_rel32_64 => opcodes.contains(&CallerOpcode::CallRel32),
                        iced_x86::Code::Jmp_rel32_64 => opcodes.contains(&CallerOpcode::JmpRel32),
                        _ => false,
                    };
                    selected
                        && op.near_branch_target() == target
                        && ctx.bounds().is_none_or(|bounds| {
                            bounds.contains(&op.ip()) && op.next_ip() <= bounds.end
                        })
                })
                .map(|op| InstructionSite(op.ip())),
        );
    }
    sites.sort_unstable_by_key(|site| site.0);
    Ok(sites)
}

/// Visit reachable blocks without following branches outside the containing root.
pub(super) fn function_calls(ctx: MatchContext<'_, '_>, address: u64) -> Result<Vec<Call>> {
    let image = ctx.image();
    let Some(root) = root_function(image, address)? else {
        return Ok(Vec::new());
    };
    let entry = root.range.start;
    let bounds = ctx.bounds();
    let start = bounds
        .as_ref()
        .map_or(entry, |range| entry.max(range.start));
    let mut pending = vec![start];
    let mut visited = HashSet::new();
    let mut calls = Vec::new();
    while let Some(block) = pending.pop() {
        if visited.contains(&block)
            || bounds.as_ref().is_some_and(|range| !range.contains(&block))
            || root_function(image, block)?.map(|f| f.range.start) != Some(entry)
        {
            continue;
        }
        let bytes = image.memory.range_from(block..)?;
        let length = bounds.as_ref().map_or(bytes.len(), |range| {
            usize::try_from(range.end - block)
                .unwrap_or(usize::MAX)
                .min(bytes.len())
        });
        let mut decoder = Decoder::with_ip(64, &bytes[..length], block, DecoderOptions::NONE);
        while decoder.can_decode() {
            let ip = decoder.ip();
            if root_function(image, ip)?.map(|f| f.range.start) != Some(entry)
                || !visited.insert(ip)
            {
                break;
            }
            let instruction = decoder.decode();
            if instruction.is_invalid() {
                if bounds.is_some() && decoder.last_error() == iced_x86::DecoderError::NoMoreBytes {
                    break;
                }
                return Err(ResolveError::new_msg(format!(
                    "invalid instruction at {ip:#x}"
                )));
            }
            match instruction.flow_control() {
                FlowControl::Call if instruction.is_call_near() => calls.push(Call {
                    site: InstructionSite(ip),
                    target: Address(instruction.near_branch_target()),
                }),
                FlowControl::ConditionalBranch => pending.push(instruction.near_branch_target()),
                FlowControl::UnconditionalBranch => {
                    pending.push(instruction.near_branch_target());
                    break;
                }
                FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Exception => break,
                _ => {}
            }
        }
    }
    calls.sort_unstable_by_key(|call| call.site.0);
    Ok(calls)
}
