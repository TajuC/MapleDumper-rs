//! Linear disassembly of a code region, made divisible. A sweep decodes from the start of the region and
//! each instruction says where the next one begins, so asking "is there an instruction at this address"
//! seems to need everything before it. It does not: no instruction is longer than 15 bytes, so some
//! instruction starts within any 15 consecutive offsets, and decoding from each of them soon converges on
//! one common path. Past the point where all fifteen agree, that path is the sweep's own.
//!
//! That gives exact answers from a short local decode, and exact starting points for splitting a region
//! between threads.

use iced_x86::{Decoder, DecoderOptions, Instruction};
use rayon::prelude::*;

use super::bitness;
use crate::pattern::Arch;

const MAX_INSTR: usize = 15;
// How far back to look for the paths to converge at first; it grows until they do.
const LOOK_BACK: usize = 64;
// How far back is worth looking before a split falls back on the part before it.
const SPLIT_LOOK_BACK: usize = 1 << 12;

/// What a sweep does after bytes that do not decode: carry on where the decoder stopped, or retry one
/// byte further along. The two disagree inside data embedded in code, and each caller relies on its own.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Resync {
    Decoder,
    NextByte,
}

#[derive(Clone, Copy)]
pub(super) struct Sweep<'c> {
    code: &'c [u8],
    base: usize,
    arch: Arch,
    resync: Resync,
}

impl<'c> Sweep<'c> {
    /// The sweep over `code`, which is mapped at the absolute address `base`.
    pub(super) fn new(code: &'c [u8], base: usize, arch: Arch, resync: Resync) -> Self {
        Self {
            code,
            base,
            arch,
            resync,
        }
    }

    fn decoder(&self) -> Decoder<'c> {
        Decoder::with_ip(
            bitness(self.arch),
            self.code,
            self.base as u64,
            DecoderOptions::NONE,
        )
    }

    // Decode at `pos` into `instr` and return where the sweep goes next.
    fn step(&self, decoder: &mut Decoder<'c>, instr: &mut Instruction, pos: usize) -> usize {
        decoder
            .set_position(pos)
            .expect("sweep positions stay inside the region");
        decoder.set_ip((self.base + pos) as u64);
        decoder.decode_out(instr);
        if self.resync == Resync::NextByte && (instr.is_invalid() || instr.len() == 0) {
            pos + 1
        } else {
            decoder.position()
        }
    }

    /// The last position at or before `at` where the sweep decodes an instruction.
    pub(super) fn position_at_or_before(&self, at: usize) -> usize {
        self.converge(at, usize::MAX)
            .expect("the paths meet at the region's start at the latest")
            .0
    }

    /// Where the sweep enters each part of `part` bytes: its first position at or after the part's start.
    fn entries(&self, part: usize) -> Vec<usize> {
        let mut decoder = self.decoder();
        let mut instr = Instruction::default();
        let mut entries = vec![0];
        for start in (part..self.code.len()).step_by(part) {
            let entry = match self.converge(start, SPLIT_LOOK_BACK) {
                Some((last, next)) => {
                    if last == start {
                        last
                    } else {
                        next
                    }
                }
                // Megabytes of one repeated byte, such as an unbacked section reads as, keep the paths
                // apart for good. Carry on from the last entry instead; inside such a run every step is
                // the same length, so most of the way can be covered at once.
                None => {
                    let mut pos = entries[entries.len() - 1];
                    if self.is_run(pos, start) {
                        let stride = self.step(&mut decoder, &mut instr, pos) - pos;
                        pos += (start - pos) / stride * stride;
                    }
                    while pos < start {
                        pos = self.step(&mut decoder, &mut instr, pos);
                    }
                    pos
                }
            };
            entries.push(entry);
        }
        entries
    }

    // Whether one byte value fills everything an instruction starting in `[from, to)` could cover.
    fn is_run(&self, from: usize, to: usize) -> bool {
        self.code
            .get(from..to + MAX_INSTR)
            .is_some_and(|run| run.iter().all(|&b| b == run[0]))
    }

    /// Decode the instruction the sweep places over the byte at `at`, with its position.
    pub(super) fn instruction_over(&self, at: usize) -> (usize, Instruction) {
        let pos = self.position_at_or_before(at);
        let mut instr = Instruction::default();
        self.step(&mut self.decoder(), &mut instr, pos);
        (pos, instr)
    }

    // Find the sweep positions `last <= at < next`, looking back at most about `reach` bytes.
    fn converge(&self, at: usize, reach: usize) -> Option<(usize, usize)> {
        let mut decoder = self.decoder();
        let mut instr = Instruction::default();
        let mut back = LOOK_BACK;
        loop {
            let from = at.saturating_sub(back);
            // The region's start is on the path by definition; elsewhere any of 15 offsets may be.
            let mut paths: Vec<usize> = if from == 0 {
                vec![0]
            } else {
                (from..from + MAX_INSTR).collect()
            };
            // Always advance the path that is furthest behind; two that meet stay together.
            while paths.len() > 1 && paths[0] <= at {
                let next = self.step(&mut decoder, &mut instr, paths[0]);
                paths.remove(0);
                if let Err(slot) = paths.binary_search(&next) {
                    paths.insert(slot, next);
                }
            }
            let mut last = paths[0];
            if paths.len() == 1 && last <= at {
                loop {
                    let next = self.step(&mut decoder, &mut instr, last);
                    if next > at {
                        return Some((last, next));
                    }
                    last = next;
                }
            }
            if back >= reach {
                return None;
            }
            back *= 4;
        }
    }

    /// Run the whole sweep split over threads. `visit` sees every position in order within its part, with
    /// the decoded instruction (possibly invalid); the parts come back in address order.
    pub(super) fn split<T, F>(&self, part: usize, visit: F) -> Vec<T>
    where
        T: Default + Send,
        F: Fn(&mut T, usize, &Instruction) + Sync,
    {
        self.entries(part)
            .into_par_iter()
            .enumerate()
            .map(|(k, entry)| {
                let mut out = T::default();
                let end = ((k + 1) * part).min(self.code.len());
                let mut decoder = self.decoder();
                let mut instr = Instruction::default();
                let mut pos = entry;
                if pos < end {
                    let _ = decoder.set_position(pos);
                    decoder.set_ip((self.base + pos) as u64);
                }
                while pos < end {
                    decoder.decode_out(&mut instr);
                    visit(&mut out, pos, &instr);
                    if self.resync == Resync::NextByte && instr.is_invalid() {
                        pos += 1;
                        let _ = decoder.set_position(pos);
                        decoder.set_ip((self.base + pos) as u64);
                    } else {
                        pos = decoder.position();
                    }
                }
                out
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every position the undivided sweep visits, exactly as the serial loops in this module's callers
    // walk it.
    fn serial(code: &[u8], arch: Arch, resync: Resync) -> Vec<usize> {
        let mut decoder = Decoder::with_ip(bitness(arch), code, 0x40_0000, DecoderOptions::NONE);
        let mut instr = Instruction::default();
        let mut out = Vec::new();
        while decoder.can_decode() {
            let pos = decoder.position();
            out.push(pos);
            decoder.decode_out(&mut instr);
            if resync == Resync::NextByte && (instr.is_invalid() || instr.len() == 0) {
                decoder.set_position(pos + 1).unwrap();
            }
        }
        out
    }

    // Random bytes are the hard case: invalid encodings, prefixes and overlapping decodes everywhere.
    // Runs of a repeated byte keep the fifteen paths apart for as long as the run lasts.
    fn hostile_code(seed: u64, len: usize) -> Vec<u8> {
        let mut rng = seed;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut code = Vec::with_capacity(len);
        while code.len() < len {
            if next() % 24 == 0 {
                let byte = [0x00, 0xCC, 0x66, 0x40, 0xF0, 0x05][(next() % 6) as usize];
                code.extend(std::iter::repeat_n(byte, (next() % 300) as usize));
            } else {
                code.push(next() as u8);
            }
        }
        code.truncate(len);
        code
    }

    #[test]
    fn a_split_carries_on_through_runs_where_no_paths_converge() {
        // Runs much longer than a split looks back, entered at an odd offset, of bytes that decode to
        // two-byte, one-byte and never-ending instructions.
        for (byte, arch) in [
            (0x00, Arch::X64),
            (0x00, Arch::X86),
            (0xCC, Arch::X64),
            (0x66, Arch::X86),
        ] {
            let mut code = vec![0x90, 0xB8, 1, 2, 3, 4, 0x48, 0x89, 0xE5];
            code.extend(vec![byte; 5 * SPLIT_LOOK_BACK + 7]);
            code.extend(hostile_code(77, 600));
            code.extend(vec![byte; 3 * SPLIT_LOOK_BACK + 2]);
            for resync in [Resync::Decoder, Resync::NextByte] {
                let sweep = Sweep::new(&code, 0x40_0000, arch, resync);
                for part in [1500, SPLIT_LOOK_BACK] {
                    let parts: Vec<Vec<usize>> =
                        sweep.split(part, |out: &mut Vec<usize>, pos, _| out.push(pos));
                    assert_eq!(
                        parts.concat(),
                        serial(&code, arch, resync),
                        "{byte:#x} {arch:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn local_answers_and_split_sweeps_match_the_serial_sweep() {
        for seed in 1..=12u64 {
            let len = 400 + (seed as usize * 211) % 1500;
            let code = hostile_code(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15), len);
            for arch in [Arch::X86, Arch::X64] {
                for resync in [Resync::Decoder, Resync::NextByte] {
                    let sweep = Sweep::new(&code, 0x40_0000, arch, resync);
                    let expected = serial(&code, arch, resync);
                    for at in 0..len {
                        let i = expected.partition_point(|&p| p <= at) - 1;
                        assert_eq!(sweep.position_at_or_before(at), expected[i], "at {at}");
                    }
                    for part in [16, 97, 512, len + 1] {
                        let parts: Vec<Vec<usize>> =
                            sweep.split(part, |out: &mut Vec<usize>, pos, _| out.push(pos));
                        assert_eq!(parts.concat(), expected, "seed {seed} part {part}");
                    }
                }
            }
        }
    }
}
