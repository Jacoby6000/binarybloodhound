//! Original: <https://github.com/Jacoby6000/patternsleuth/blob/3de6cfae694a95db619eddb989f0e2a9c0891ac6/patternsleuth/src/resolvers/unreal/gmalloc.rs>

use super::scan::scan;
use binary_bloodhound::BinaryMatcher;
use futures::join;
use iced_x86::{Code, OpKind, Register};
use itertools::Itertools;

use super::util;
use patternsleuth::{
    disassemble::{Control, disassemble},
    resolvers::{Result, impl_resolver_singleton, try_ensure_one},
};

pub use super::models::memory::GMalloc;
impl_resolver_singleton!(all, GMalloc, |ctx| async {
    let (patterns, strings) = join!(
        ctx.resolve(GMallocPatterns::resolver()),
        ctx.resolve(GMallocString::resolver()),
    );
    Ok(Self(patterns.map(|r| r.0).or(strings.map(|r| r.0))?))
});

pub use super::models::memory::GMallocPatterns;
impl_resolver_singleton!(all, GMallocPatterns, |ctx| async {
    let patterns = [
        "48 ?? ?? f0 ?? 0f b1 ?? | ?? ?? ?? ?? 74 ?? ?? 85 ?? 74 ?? ?? 8b", // Purgatory
        "eb 03 ?? 8b ?? 48 8b ?? f0 ?? 0f b1 ?? | ?? ?? ?? ?? 74 ?? ?? 85 ?? 74 ?? ?? 8b", // Purg_notX
        "e8 ?? ?? ?? ?? 48 8b ?? f0 ?? 0f b1 ?? | ?? ?? ?? ?? 74 ?? ?? 85 ?? 74 ?? ?? 8b", // Purg_withX
        "48 85 C9 74 2E 53 48 83 EC 20 48 8B D9 48 8B ?? | ?? ?? ?? ?? 48 85 C9",          // A
        "75 ?? E8 ?? ?? ?? ?? 48 8b 0d | ?? ?? ?? ?? 48 8b ?? 48 ?? ?? ff 50 ?? 48 83 c4 ?? ?? c3", // bnew1
        "48 85 C9 74 ?? 4C 8B 05 | ?? ?? ?? ?? 4D 85 C0 0F 84", // altshort
        "48 ?? ?? ?? ?? ?? ?? e8 ?? ?? ?? ?? 48 8b 0d | ?? ?? ?? ?? 48 8b 01 ff 50 ?? 84 c0 75 ?? b9 38 00 00 00", // gcreatemallocshort
        "84 C0 75 ?? B9 38 00 00 00 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 48 85 c0 74 ?? 48 8b 0d | ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 89", // gcreatemallocmiddle
        "ff 15 ?? ?? ?? ?? 48 8b 5c 24 ?? 48 89 3d | ?? ?? ?? ?? 48 8b 7c 24 20 48 83 c4 28 c3", // gcreatemallocend
        "48 89 ?? f0 ?? 0f b1 ?? | ?? ?? ?? ?? 48 39 ?? 74 ?? 48 8b 1d", // clang1
        "48 89 ?? f0 ?? 0f b1 ?? | ?? ?? ?? ?? 48 39 ?? 75 ?? 48 83 c4", // clang2
        "48 89 5C 24 08 57 48 83 EC 20 48 8B F9 ?? ?? ?? ?? ?? ?? ?? ?? ?? 48 85 C9 75 ?? E8 ?? ?? ?? FF 48 8B 0D | ?? ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 48 ?? ?? ?? ?? 48",
        "48 89 5C 24 08 57 48 83 EC ?? 48 83 3D ?? ?? ?? ?? 00 8B DA 48 8B F9 75 07 E8 ?? ?? ?? FF EB 07 33 C9 E8 ?? ?? ?? FF 48 8B 0D | ?? ?? ?? ?? 44 8B C3 48 8B D7 48 8B 01 FF 50 10 80 3D ?? ?? ?? ?? 00 48 8B D8 75 ?? 48 8B 05 ?? ?? ?? ?? 48 85 C0 75 05 E8 ?? ?? ?? FF ?? 44 24 ?? 01",
        "48 89 5C 24 08 57 48 83 EC 20 48 8B F9 8B DA 48 8B 0D | ?? ?? ?? ?? 48 85 C9 75 2E 65 48 8B 04 25 58 00 00 00 44 8B 05 ?? ?? ?? ?? BA 18 00 00 00 4E 8B 04 C0 42 8B 04 02 39 05 ?? ?? ?? ?? 7E 09 EB 1E 48 8B 0D ?? ?? ?? ?? 48 8B 01 44 8B C3 48 8B D7 48 8B 5C 24 30 48 83 C4 20 5F 48 FF 60 10 48 8D 0D",
    ];

    BinaryMatcher::patterns(patterns)?
        .rip4()
        .ensure_one()
        .resolve(ctx)
        .await
        .map(|node| Self(*node.value))
});

pub use super::models::memory::GMallocString;
impl_resolver_singleton!(collect, GMallocString);

impl_resolver_singleton!(PEImage, GMallocString, |ctx| async {
    use iced_x86::FlowControl;
    use patternsleuth::image::Image;
    use std::collections::HashSet;

    let strings = scan(ctx, util::utf16_pattern("DeleteFile %s\0")).await;
    let refs = util::scan_xrefs(ctx, &strings).await;

    let fns = util::root_functions(ctx, &refs)?;

    fn find_global(
        img: &Image<'_>,
        f: u64,
        depth: usize,
        searched: &mut HashSet<u64>,
    ) -> Result<Option<u64>> {
        searched.insert(f);

        let mut mov_rcx = None;
        let mut possible_gmalloc = vec![];
        let mut calls = vec![];

        disassemble(img, f, |inst| {
            let cur = inst.ip();
            if !(f..f + 1000).contains(&cur)
                && Some(f) != img.get_root_function(cur)?.map(|f| f.range.start)
            {
                return Ok(Control::Break);
            }

            if inst.code() == Code::Cmp_rm64_imm8
                && inst.memory_base() == Register::RIP
                && inst.op0_kind() == OpKind::Memory
                && inst.op1_kind() == OpKind::Immediate8to64
                && inst.immediate8() == 0
            {
                possible_gmalloc.push(inst.ip_rel_memory_address());
            }

            if inst.code() == Code::Test_rm64_r64
                && inst.op0_register() == Register::RCX
                && inst.op1_register() == Register::RCX
                && let Some(mov_rcx) = mov_rcx
            {
                possible_gmalloc.push(mov_rcx);
            }

            if inst.code() == Code::Mov_r64_rm64
                && inst.memory_base() == Register::RIP
                && inst.op0_register() == Register::RCX
            {
                mov_rcx = Some(inst.ip_rel_memory_address());
            } else {
                mov_rcx = None;
            }

            match inst.flow_control() {
                FlowControl::Call
                | FlowControl::ConditionalBranch
                | FlowControl::UnconditionalBranch => {
                    let call = inst.near_branch_target();
                    if Some(f) != img.get_root_function(call)?.map(|f| f.range.start) {
                        calls.push(call);
                    }
                }
                _ => {}
            }

            Ok(Control::Continue)
        })?;

        if let [gmalloc] = possible_gmalloc.as_slice() {
            Ok(Some(*gmalloc))
        } else {
            if depth > 0 {
                for call in calls.iter().rev() {
                    if !searched.contains(call) {
                        let res = find_global(img, *call, depth - 1, searched)?;
                        if res.is_some() {
                            return Ok(res);
                        }
                    }
                }
            }
            Ok(None)
        }
    }

    let fns = fns
        .into_iter()
        .map(|f| find_global(ctx.image(), f, 3, &mut Default::default()))
        .flatten_ok();

    Ok(Self(try_ensure_one(fns)?))
});

impl_resolver_singleton!(ElfImage, GMallocString, |ctx| async {
    use futures::try_join;

    let string_xref_used_by = |pattern: &'static str| async {
        let strings = scan(ctx, util::utf8_pattern(pattern)).await;
        let refs = util::scan_xrefs(ctx, &strings).await;

        let fns = util::root_functions(ctx, &refs)?;

        Result::<Vec<_>>::Ok(util::scan_xcalls(ctx, &fns).await)
    };

    let (fns, fns2) = try_join!(
        string_xref_used_by("/proc/meminfo\0"),
        string_xref_used_by("Refusing to run with the root privileges.\n\0"),
    )?;
    // another possible address for FMemory::GCreateMalloc
    let fns2 = fns2.into_iter().map(|x| x..x + 24).collect_vec();

    let fns = fns
        .into_iter()
        .filter(|x| fns2.iter().any(|y| y.contains(x)))
        .map(|f| -> Result<Option<u64>> {
            let mut possible_gmalloc = vec![];
            disassemble(ctx.image(), f, |inst| {
                let cur = inst.ip();
                if !(f..f + 20).contains(&cur) {
                    return Ok(Control::Break);
                }

                // find mov rdi
                if inst.code() == Code::Mov_r64_rm64
                    && inst.memory_base() == Register::RIP
                    && inst.op0_kind() == OpKind::Register
                    && inst.op1_kind() == OpKind::Memory
                {
                    possible_gmalloc.push(inst.ip_rel_memory_address());
                }
                Ok(Control::Continue)
            })?;
            Ok(match possible_gmalloc.as_slice() {
                [first, second] if first == second => Some(*first),
                _ => None,
            })
        })
        .flatten_ok();

    Ok(Self(try_ensure_one(fns)?))
});

#[cfg(all(test, feature = "image-elf"))]
mod tests {
    use super::*;
    use crate::ue::tests::{elf_two_function_image, relative};

    fn string_anchor_bytes(distance: usize, loads: &[u64]) -> Vec<u8> {
        let mut bytes = vec![0x90; 0x400];
        for (start, target, text) in [
            (0, 0x1200, "/proc/meminfo\0"),
            (
                0x40,
                0x1240,
                "Refusing to run with the root privileges.\n\0",
            ),
        ] {
            relative(&mut bytes, start, &[0x48, 0x8d, 0x05], target);
            bytes[start + 7] = 0xc3;
            let offset = (target - 0x1000) as usize;
            bytes[offset..offset + text.len()].copy_from_slice(text.as_bytes());
        }
        relative(&mut bytes, 0x100, &[0xe8], 0x1040);
        let caller = 0x100 + distance;
        relative(&mut bytes, caller, &[0xe8], 0x1000);
        for (index, target) in loads.iter().enumerate() {
            relative(
                &mut bytes,
                caller + 5 + index * 7,
                &[0x48, 0x8b, 0x3d],
                *target,
            );
        }
        bytes[caller + 5 + loads.len() * 7] = 0xc3;
        bytes
    }

    #[test]
    fn elf_string_anchor_load_cardinality() {
        for (loads, expected) in [
            (&[][..], None),
            (&[0x1380][..], None),
            (&[0x1380, 0x1380][..], Some(0x1380)),
            (&[0x1380, 0x1390][..], None),
            (&[0x1380, 0x1380, 0x1380][..], None),
        ] {
            let image = elf_two_function_image(string_anchor_bytes(16, loads));
            let result = image.resolve(GMallocString::resolver());

            assert_eq!(result.as_ref().ok().map(|value| value.0), expected);
            if expected.is_none() {
                assert!(result.is_err(), "loads: {loads:?}");
            }
        }
    }

    #[test]
    fn elf_string_anchors_preserve_caller_window_and_matching_loads() {
        for (distance, equal_loads, expected) in [
            (16, true, Some(0x1380)),
            (23, true, Some(0x1380)),
            (24, true, None),
            (16, false, None),
        ] {
            let bytes = string_anchor_bytes(
                distance,
                &[0x1380, if equal_loads { 0x1380 } else { 0x1390 }],
            );
            let image = elf_two_function_image(bytes);
            let result = image.resolve(GMallocString::resolver());
            let upstream =
                image.resolve(patternsleuth::resolvers::unreal::gmalloc::GMallocString::resolver());

            assert_eq!(result.as_ref().ok().map(|value| value.0), expected);
            assert_eq!(
                result
                    .map(|value| value.0)
                    .map_err(|error| error.to_string()),
                upstream
                    .map(|value| value.0)
                    .map_err(|error| error.to_string())
            );
        }
    }
}
