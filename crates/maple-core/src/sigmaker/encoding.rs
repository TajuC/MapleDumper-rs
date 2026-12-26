//! Encoding-fingerprint relocation: find the same function across builds by the instruction
//! *encoding shape* with relocatable operand values masked.
//!
//! The mnemonic-stream fingerprint ([`super::identity`]) ties on template-instanced code: many
//! sibling instantiations share an identical mnemonic stream, so it finds the right *shape* but
//! cannot pick the right *instance* (measured on the real GMS corpus: the true v84 site and an
//! impostor sibling both score 1.0 mnemonic similarity). The byte AOB disambiguates them only
//! because it keeps the exact operand bytes.
//!
//! This module captures exactly what the byte AOB keeps and the mnemonic stream drops: per
//! instruction, the mnemonic plus its operand *registers* and operand/displacement *sizes*, while
//! masking the immediate and displacement *values* (which are frame offsets and relocated addresses
//! that drift even between same-source builds). It is the AOB's wildcard discipline generalised: `mov
//! bl` vs `mov al` (register) and `lea esi,[ebp+disp8]` vs `lea esi,[ebp+disp32]` (displacement size)
//! separate two siblings, while the wildcarded disp/imm values do not pollute the comparison. Two
//! template siblings differ here on exactly the bytes the AOB fixes; the true cross-build twin does
//! not, so the true site is the unique high match where the mnemonic stream only tied.
//!
//! The signal is precise but local: it bridges same-codegen hops (a minor version bump that shifts
//! operands but not register allocation), and it correctly DECLINES across a true recompile, where
//! register allocation itself changes and no window matches uniquely.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use iced_x86::{
    Code, Decoder, DecoderOptions, EncodingKind, FlowControl, Instruction, Mnemonic,
    OpCodeOperandKind, OpCodeTableKind, OpKind,
};
use rayon::prelude::*;

use super::types::ImageInput;
use super::{bitness, read_at};
use crate::pattern::Arch;

// How many instructions of encoding to fingerprint. Long enough to span a template instance's body
// past its shared prologue, short enough not to spill into the self-similar neighbour that follows it
// (measured: past ~48 instructions a sibling out-scores the true twin as the window runs into a clone
// of the next instance). The stream also stops early at a `ret`.
const ENC_MAX_INSTRS: usize = 48;
const ENC_WINDOW_BYTES: usize = ENC_MAX_INSTRS * 8 + 16;

// The size class of an immediate operand: the width it is *encoded* at, never its value. The size
// (imm8 vs imm32) is a stable codegen choice that survives same-source rebuilds; the value is a
// constant or frame offset that may not. The memory-displacement size comes straight from iced's
// `memory_displ_size`, which is the encoded width, so no value-based heuristic is needed there.
fn imm_size_class(k: OpKind) -> u8 {
    match k {
        OpKind::Immediate8
        | OpKind::Immediate8_2nd
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64 => 1,
        OpKind::Immediate16 => 2,
        OpKind::Immediate32 | OpKind::Immediate32to64 => 4,
        OpKind::Immediate64 => 8,
        _ => 0,
    }
}

/// A 64-bit hash of one instruction's encoding shape: its mnemonic, each operand's register and the
/// memory addressing form, and the operand/displacement *sizes*, with immediate and displacement
/// *values* deliberately excluded. Register allocation and operand sizes are kept (they are the
/// per-instance discriminator the byte AOB relies on); the volatile values are dropped.
///
/// FNV-1a folds those fields into one 64-bit token (F9). A hash collision would make two
/// differently-encoded instructions compare equal in the LCS, a theoretical false-token-match path, but
/// at 64 bits over a per-function window of tens of tokens the collision probability is negligible, and
/// the caller's similarity, uniqueness-margin, and mutual-consistency gates would still have to pass.
fn enc_hash(instr: &Instruction) -> u64 {
    shape_hash(instr, true)
}

// `enc_hash`, or with `address` unset the same without anything a SIB byte could still decide.
fn shape_hash(instr: &Instruction, address: bool) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut fold = |x: u64| {
        h ^= x;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    };
    fold(instr.mnemonic() as u64);
    for i in 0..instr.op_count() {
        let k = instr.op_kind(i);
        match k {
            OpKind::Register => {
                fold(1);
                fold(instr.op_register(i) as u64);
            }
            OpKind::Memory if !address => fold(3),
            OpKind::Memory => {
                // Registers and scale plus the *encoded displacement width* (disp8 vs disp32), never
                // the displacement value: `[ebp-0x3C]` (disp8) and `[ebp-0x210]` (disp32) differ here
                // exactly as the byte AOB's fixed bytes do, while two disp8 frame offsets do not.
                fold(2);
                fold(instr.memory_base() as u64);
                fold(instr.memory_index() as u64);
                fold(instr.memory_index_scale() as u64);
                fold(u64::from(instr.memory_displ_size()));
            }
            OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => {
                fold(4);
                fold(imm_size_class(k) as u64);
            }
            _ => fold(5),
        }
    }
    h
}

/// The encoding-shape stream of up to [`ENC_MAX_INSTRS`] instructions from `rva`, stopping early at a
/// `ret` (the function's tail) or the first undecodable byte. Each element is an [`enc_hash`].
#[must_use]
pub(super) fn encoding_stream(img: &ImageInput, rva: usize) -> Vec<u64> {
    let mut out = Vec::with_capacity(ENC_MAX_INSTRS);
    each_token(img, rva, |token| {
        out.push(token);
        true
    });
    out
}

// Decode the encoding stream from `rva` one token at a time, for as long as `take` wants more.
fn each_token(img: &ImageInput, rva: usize, mut take: impl FnMut(u64) -> bool) {
    let copy;
    let bytes = match img.source.view(img.base + rva, ENC_WINDOW_BYTES) {
        Some(view) => view,
        None => {
            copy = read_at(img.source, img.base, rva, ENC_WINDOW_BYTES);
            &copy
        }
    };
    let ip0 = (img.base + rva) as u64;
    let mut decoder = Decoder::with_ip(bitness(img.arch), bytes, ip0, DecoderOptions::NONE);
    let mut instr = Instruction::default();
    for _ in 0..ENC_MAX_INSTRS {
        if !decoder.can_decode() {
            break;
        }
        decoder.decode_out(&mut instr);
        if instr.is_invalid() || instr.len() == 0 {
            break;
        }
        if !take(enc_hash(&instr)) || instr.flow_control() == FlowControl::Return {
            break;
        }
    }
}

const MAX_INSTR: usize = 15;
// How many leading instructions are recognised by table before a window is decoded.
const LEADING: usize = 2;

/// Which bytes an instruction with a given mnemonic can start with, taken from the decoder's own opcode
/// tables, so that an offset can be ruled out without decoding there. Prefixes are skipped and only the
/// opcode is checked, which lets some offsets through needlessly but never drops a possible one.
struct OpcodeFilter {
    arch: Arch,
    // By the first opcode byte, and by the byte after a 0x0F escape.
    first: [bool; 256],
    escaped: [bool; 256],
}

/// Recognises instructions with a given encoding. An instruction with a one-byte opcode and
/// at most a REX prefix is settled by its REX, opcode and ModRM bytes, except for the address registers a
/// SIB byte may add. So the verdict for each such combination is worked out once, along with the length
/// of the instruction, and any number of offsets can be looked up. Before that, [`Openings`] rules out
/// all but a few.
struct TokenTable {
    filter: OpcodeFilter,
    bits: u32,
    token: u64,
    // The same with the address registers left out.
    partial: u64,
    leads: [Lead; 256],
    // By the opcode's row and ModRM.
    plain: Vec<Verdict>,
    // By the opcode's row, the low four bits of the REX prefix before it, and ModRM.
    behind_rex: Vec<Verdict>,
    // By which of [`PREFIXES`] is before the opcode, its row, and ModRM. These are too rare to work out
    // ahead, so a slot is filled in the first time it is needed, with a [`Verdict`] in one byte.
    behind_prefix: Vec<AtomicU8>,
    openings: Openings,
}

// The prefixes that may change the encoding of what follows.
const PREFIXES: [u8; 5] = [0x66, 0x67, 0xF0, 0xF2, 0xF3];

/// What a byte at the start of an instruction says about its encoding being the one looked for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lead {
    /// It rules that out.
    No,
    /// Nothing: a segment override, which is no part of the encoding compared here.
    Skip,
    Rex,
    /// Another prefix, whose effect only decoding tells.
    Prefix,
    /// The first byte of a two-byte opcode, or of an instruction that goes on for longer than the tables
    /// cover.
    Escape,
    Long,
    /// An opcode the instruction can have, and its row in the tables.
    Opcode(u8),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    No,
    Yes { len: u8 },
    // Only decoding tells.
    Decode,
}

impl Verdict {
    fn pack(self) -> u8 {
        match self {
            Self::No => 1,
            Self::Decode => 2,
            Self::Yes { len } => 2 + len,
        }
    }

    fn unpack(packed: u8) -> Option<Self> {
        match packed {
            0 => None,
            1 => Some(Self::No),
            2 => Some(Self::Decode),
            _ => Some(Self::Yes { len: packed - 2 }),
        }
    }
}

impl TokenTable {
    fn new(first: &Instruction, arch: Arch) -> Self {
        let filter = OpcodeFilter::new(first.mnemonic(), arch);
        let mut opcodes: Vec<u8> = Vec::new();
        let leads = std::array::from_fn(|b| match b as u8 {
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 => Lead::Skip,
            0x40..=0x4F if matches!(arch, Arch::X64) => Lead::Rex,
            byte if filter.prefix(byte) => Lead::Prefix,
            0x0F if filter.escaped.contains(&true) => Lead::Escape,
            0x0F => Lead::No,
            _ if !filter.first[b] => Lead::No,
            // VEX, EVEX and XOP share their first byte with an opcode.
            0x62 | 0x8F | 0xC4 | 0xC5 => Lead::Long,
            opcode => {
                opcodes.push(opcode);
                Lead::Opcode(opcodes.len() as u8 - 1)
            }
        });
        let mut table = Self {
            filter,
            bits: bitness(arch),
            token: enc_hash(first),
            partial: shape_hash(first, false),
            leads,
            plain: Vec::new(),
            behind_rex: Vec::new(),
            behind_prefix: (0..PREFIXES.len() * opcodes.len() * 256)
                .map(|_| AtomicU8::new(0))
                .collect(),
            openings: Openings::default(),
        };
        let by_modrm = |code: &[u8]| -> Vec<Verdict> {
            (0..=u8::MAX)
                .map(|modrm| table.verdict(code, modrm))
                .collect()
        };
        let plain: Vec<Verdict> = opcodes.iter().flat_map(|&op| by_modrm(&[op])).collect();
        let behind_rex: Vec<Verdict> = if matches!(arch, Arch::X64) {
            let rex = opcodes
                .par_iter()
                .flat_map_iter(|&op| (0x40..=0x4Fu8).map(move |rex| [rex, op]));
            rex.flat_map_iter(|code| by_modrm(&code)).collect()
        } else {
            Vec::new()
        };
        (table.plain, table.behind_rex) = (plain, behind_rex);
        table.openings = Openings::of(&table, &opcodes);
        table
    }

    /// The verdict on instructions that start with `code` followed by `modrm`.
    fn verdict(&self, code: &[u8], modrm: u8) -> Verdict {
        let mut bytes = [0; MAX_INSTR];
        bytes[..code.len()].copy_from_slice(code);
        bytes[code.len()] = modrm;
        let instr = Decoder::new(self.bits, &bytes, DecoderOptions::NONE).decode();
        let sib = modrm & 0x07 == 0x04 && modrm < 0xC0;
        if instr.is_invalid() {
            Verdict::No
        } else if sib && shape_hash(&instr, false) == self.partial {
            Verdict::Decode
        } else if !sib && enc_hash(&instr) == self.token {
            Verdict::Yes {
                len: instr.len() as u8,
            }
        } else {
            Verdict::No
        }
    }

    fn lead(&self, byte: u8) -> Lead {
        self.leads[usize::from(byte)]
    }

    // The verdict on `code`, which starts with a prefix and an opcode.
    fn behind_prefix(&self, code: &[u8], row: usize) -> Verdict {
        let prefix = PREFIXES.iter().position(|&prefix| prefix == code[0]);
        let prefix = prefix.expect("every such prefix is listed");
        let slot = (prefix * (self.plain.len() / 256) + row) << 8 | usize::from(code[2]);
        let slot = &self.behind_prefix[slot];
        Verdict::unpack(slot.load(Ordering::Relaxed)).unwrap_or_else(|| {
            let verdict = self.verdict(&code[..2], code[2]);
            slot.store(verdict.pack(), Ordering::Relaxed);
            verdict
        })
    }

    /// The length of the instruction at `at` if it has the encoding looked for.
    fn length_at(&self, code: &[u8], at: usize) -> Option<usize> {
        for skipped in 0..MAX_INSTR {
            let rest = &code[at + skipped..];
            // Close to the end an instruction may be cut off, which its first bytes do not show.
            if rest.len() < MAX_INSTR {
                let whole = &code[at..];
                return self.filter.admits(whole).then(|| self.decode(whole))?;
            }
            let verdict = match (self.lead(rest[0]), self.lead(rest[1])) {
                (Lead::Skip, _) => continue,
                // It only counts right before the opcode.
                (Lead::Rex, Lead::Skip | Lead::Rex | Lead::Prefix) => continue,
                (Lead::Rex, Lead::Opcode(row)) => {
                    let row = usize::from(row) << 4 | usize::from(rest[0] & 0x0F);
                    self.behind_rex[row << 8 | usize::from(rest[2])]
                }
                (Lead::Opcode(row), _) => self.plain[usize::from(row) << 8 | usize::from(rest[1])],
                (Lead::Prefix, Lead::Opcode(row)) => self.behind_prefix(rest, usize::from(row)),
                (Lead::No, _) => Verdict::No,
                // Even with everything in front of it skipped, the opcode has to fit.
                _ if !self.filter.admits(rest) => Verdict::No,
                _ => Verdict::Decode,
            };
            let len = match verdict {
                Verdict::No => return None,
                Verdict::Yes { len } => usize::from(len),
                Verdict::Decode => self.decode(rest)?,
            };
            return Some(skipped + len).filter(|&len| len <= MAX_INSTR);
        }
        None
    }

    fn decode(&self, code: &[u8]) -> Option<usize> {
        let instr = Decoder::new(self.bits, code, DecoderOptions::NONE).decode();
        (!instr.is_invalid() && enc_hash(&instr) == self.token).then(|| instr.len())
    }
}

/// Rules out most offsets by the three bytes there, a vector of them at a time. The combinations that are
/// let through are sorted into buckets, one bit each, and a byte passes for those buckets that both of
/// its nibbles occur in. That lets some combinations through needlessly but never drops one.
#[derive(Default)]
struct Openings([Half; 2]);

// Eight buckets, by the low and the high nibble of each of the three bytes.
#[derive(Default)]
struct Half {
    low: [[u8; 16]; 3],
    high: [[u8; 16]; 3],
}

impl Openings {
    fn of(table: &TokenTable, opcodes: &[u8]) -> Self {
        let bytes = |lead: fn(Lead) -> bool| -> Vec<u8> {
            (0..=u8::MAX).filter(|&b| lead(table.lead(b))).collect()
        };
        let any = bytes(|_| true);
        let rex = bytes(|lead| lead == Lead::Rex);
        let prefixes = bytes(|lead| matches!(lead, Lead::Skip | Lead::Prefix));
        let long = bytes(|lead| matches!(lead, Lead::Escape | Lead::Long));
        let starts = bytes(|lead| lead != Lead::No);
        let modrm = |verdicts: &[Verdict]| -> Vec<u8> {
            (0..=u8::MAX)
                .zip(verdicts)
                .filter(|(_, verdict)| **verdict != Verdict::No)
                .map(|(modrm, _)| modrm)
                .collect()
        };

        let mut openings = Self::default();
        // Prefixes that agree in their high nibble, or in their low ones, make for exact buckets.
        let groups: [fn(u8) -> bool; 3] = [|b| b < 0x40, |b| b >> 4 == 6, |b| b >> 4 == 0xF];
        for (bucket, group) in groups.into_iter().enumerate() {
            let group: Vec<u8> = prefixes.iter().copied().filter(|&b| group(b)).collect();
            openings.admit(bucket, &group, &starts, &any);
            openings.admit(3 + bucket, &rex, &group, &any);
        }
        openings.admit(6, &rex, &rex, &any);
        openings.admit(7, &rex, &long, &any);
        openings.admit(8, &long, &any, &any);
        for (row, &opcode) in opcodes.iter().enumerate() {
            let plain = modrm(&table.plain[row << 8..][..256]);
            openings.admit(10 + row % 6, &[opcode], &plain, &any);
            for (&prefix, verdicts) in rex.iter().zip(
                table
                    .behind_rex
                    .get(row << 12..)
                    .unwrap_or_default()
                    .chunks(256),
            ) {
                openings.admit(9, &[prefix], &[opcode], &modrm(verdicts));
            }
        }
        openings
    }

    fn admit(&mut self, bucket: usize, first: &[u8], second: &[u8], third: &[u8]) {
        if first.is_empty() || second.is_empty() || third.is_empty() {
            return;
        }
        let half = &mut self.0[bucket / 8];
        for (k, bytes) in [first, second, third].into_iter().enumerate() {
            for byte in bytes {
                half.low[k][usize::from(byte & 0x0F)] |= 1 << (bucket % 8);
                half.high[k][usize::from(byte >> 4)] |= 1 << (bucket % 8);
            }
        }
    }

    fn admits(&self, bytes: [u8; 3]) -> bool {
        self.0.iter().any(|half| {
            let buckets = bytes.iter().enumerate().fold(0xFF, |buckets, (k, byte)| {
                buckets
                    & half.low[k][usize::from(byte & 0x0F)]
                    & half.high[k][usize::from(byte >> 4)]
            });
            buckets != 0
        })
    }

    /// Hand every offset below `to` that is not ruled out to `visit`, ascending.
    fn each(&self, code: &[u8], to: usize, mut visit: impl FnMut(usize)) {
        #[cfg(target_arch = "x86_64")]
        let covered = if std::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support was just checked.
            unsafe { self.each_in_vectors(code, to, &mut visit) }
        } else {
            0
        };
        #[cfg(not(target_arch = "x86_64"))]
        let covered = 0;
        for at in covered..to {
            // The last two offsets have too few bytes to tell.
            if code[at..]
                .first_chunk()
                .is_none_or(|&bytes| self.admits(bytes))
            {
                visit(at);
            }
        }
    }

    // Returns the offset from which on there is no whole vector left.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn each_in_vectors(&self, code: &[u8], to: usize, visit: &mut impl FnMut(usize)) -> usize {
        use core::arch::x86_64::{
            __m256i, _mm_loadu_si128, _mm256_and_si256, _mm256_broadcastsi128_si256,
            _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8, _mm256_or_si256,
            _mm256_set1_epi8, _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_srli_epi16,
        };
        const LANE: usize = 32;
        let table = |entries: &[u8; 16]| {
            // SAFETY: sixteen bytes are half a vector.
            _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(entries.as_ptr().cast()) })
        };
        let halves = self.0.each_ref().map(|half| {
            (
                half.low.each_ref().map(table),
                half.high.each_ref().map(table),
            )
        });
        let nibble = _mm256_set1_epi8(0x0F);
        let mut at = 0;
        while at + LANE <= to && at + LANE + 2 <= code.len() {
            let nibbles: [(__m256i, __m256i); 3] = [0, 1, 2].map(|k| {
                // SAFETY: the condition above covers a vector from each of the three offsets.
                let bytes = unsafe { _mm256_loadu_si256(code.as_ptr().add(at + k).cast()) };
                (
                    _mm256_and_si256(bytes, nibble),
                    _mm256_and_si256(_mm256_srli_epi16::<4>(bytes), nibble),
                )
            });
            let [a, b] = halves.map(|(low, high)| {
                let passed = |k: usize| {
                    _mm256_and_si256(
                        _mm256_shuffle_epi8(low[k], nibbles[k].0),
                        _mm256_shuffle_epi8(high[k], nibbles[k].1),
                    )
                };
                _mm256_and_si256(_mm256_and_si256(passed(0), passed(1)), passed(2))
            });
            let none = _mm256_cmpeq_epi8(_mm256_or_si256(a, b), _mm256_setzero_si256());
            let mut bits = !_mm256_movemask_epi8(none) as u32;
            while bits != 0 {
                visit(at + bits.trailing_zeros() as usize);
                bits &= bits - 1;
            }
            at += LANE;
        }
        at
    }
}

/// A function to find again by its encoding, prepared for comparing many windows with it.
pub(super) struct Reference {
    tokens: Vec<u64>,
    // At which positions of the stream each token occurs.
    positions: HashMap<u64, u64>,
    // For recognising its first instructions.
    leading: Vec<TokenTable>,
}

impl Reference {
    pub(super) fn new(img: &ImageInput, rva: usize) -> Self {
        let tokens = encoding_stream(img, rva);
        let mut positions: HashMap<u64, u64> = HashMap::new();
        for (i, &token) in tokens.iter().enumerate() {
            *positions.entry(token).or_default() |= 1 << i;
        }
        let bytes = read_at(img.source, img.base, rva, LEADING * MAX_INSTR);
        let leading = Decoder::new(bitness(img.arch), &bytes, DecoderOptions::NONE)
            .iter()
            .take(LEADING.min(tokens.len()))
            .map(|instr| TokenTable::new(&instr, img.arch))
            .collect();
        Self {
            tokens,
            positions,
            leading,
        }
    }

    /// Its [`encoding_stream`].
    pub(super) fn tokens(&self) -> &[u64] {
        &self.tokens
    }

    /// The [`encoding_similarity`] of the window at `rva`. `None` when it does not start with the
    /// reference's leading tokens, or once it is certain to score below `floor`.
    fn score(&self, img: &ImageInput, rva: usize, floor: f64) -> Option<f64> {
        let gate = &self.tokens[..PREFIX_GATE.min(self.tokens.len())];
        // The common subsequence so far, one machine word per token: each zero bit is one step.
        let mut row = u64::MAX;
        let mut len = 0usize;
        let mut hopeless = false;
        each_token(img, rva, |token| {
            if gate.get(len).is_some_and(|&expected| expected != token) {
                hopeless = true;
                return false;
            }
            let hits = row & self.positions.get(&token).copied().unwrap_or(0);
            row = row.wrapping_add(hits) | (row & !hits);
            len += 1;
            // At best every further token matches, until the reference runs out or the window is full.
            // Going on past that only lengthens the window, which lowers the score.
            let common = (!row).count_ones() as usize;
            let more = (self.tokens.len() - common).min(ENC_MAX_INSTRS - len);
            hopeless = dice(common + more, self.tokens.len() + len + more) < floor;
            !hopeless
        });
        (!hopeless && len >= gate.len())
            .then(|| dice((!row).count_ones() as usize, self.tokens.len() + len))
    }
}

fn dice(common: usize, total: usize) -> f64 {
    (2.0 * common as f64) / total as f64
}

/// Have the decoder library build its opcode tables on the side. It does so when they are first asked for,
/// and that takes long enough to hold up the first search by encoding.
pub(super) fn load_opcode_tables() {
    rayon::spawn(|| {
        let _ = Code::INVALID.op_code();
    });
}

impl OpcodeFilter {
    fn new(mnemonic: Mnemonic, arch: Arch) -> Self {
        let mut first = [false; 256];
        let mut escaped = [false; 256];
        for code in Code::values().filter(|code| code.mnemonic() == mnemonic) {
            let info = code.op_code();
            // Two-byte opcodes such as D9 C0 are listed whole, most significant byte first.
            let opcode = match info.op_code_len() {
                2 => info.op_code() >> 8,
                _ => info.op_code(),
            } as usize;
            // Some opcodes hold a register number in their low three bits.
            let in_opcode = info.op_kinds().iter().any(|kind| {
                matches!(
                    kind,
                    OpCodeOperandKind::r8_opcode
                        | OpCodeOperandKind::r16_opcode
                        | OpCodeOperandKind::r32_opcode
                        | OpCodeOperandKind::r64_opcode
                )
            });
            let opcodes = opcode..opcode + if in_opcode { 8 } else { 1 };
            match (info.encoding(), info.table()) {
                (EncodingKind::Legacy, OpCodeTableKind::Normal) => first[opcodes].fill(true),
                (EncodingKind::Legacy, OpCodeTableKind::T0F) => escaped[opcodes].fill(true),
                (EncodingKind::Legacy, OpCodeTableKind::T0F38) => escaped[0x38] = true,
                (EncodingKind::Legacy, _) => escaped[0x3A] = true,
                (EncodingKind::D3NOW, _) => escaped[0x0F] = true,
                (EncodingKind::VEX, _) => first[0xC4..=0xC5].fill(true),
                (EncodingKind::XOP, _) => first[0x8F] = true,
                (EncodingKind::EVEX | EncodingKind::MVEX, _) => first[0x62] = true,
                // An encoding this filter does not know: rule nothing out.
                _ => {
                    first.fill(true);
                    escaped.fill(true);
                }
            }
        }
        Self {
            arch,
            first,
            escaped,
        }
    }

    fn prefix(&self, b: u8) -> bool {
        matches!(
            b,
            0x26 | 0x2E | 0x36 | 0x3E | 0x64..=0x67 | 0xF0 | 0xF2 | 0xF3
        ) || (0x40..=0x4F).contains(&b) && matches!(self.arch, Arch::X64)
    }

    fn admits(&self, code: &[u8]) -> bool {
        let mut rest = code.iter().take(MAX_INSTR).copied();
        match rest.find(|&b| !self.prefix(b)) {
            Some(0x0F) => rest.next().is_some_and(|b| self.escaped[usize::from(b)]),
            Some(b) => self.first[usize::from(b)],
            None => false,
        }
    }
}

// Length of the longest common subsequence of two encoding streams. Order-preserving and
// insertion-tolerant, so one extra or dropped instruction across a build costs one position rather
// than desynchronising the rest.
fn lcs_len(a: &[u64], b: &[u64]) -> usize {
    if a.is_empty() || b.is_empty() {
        return 0;
    }
    let mut prev = vec![0usize; b.len() + 1];
    let mut cur = vec![0usize; b.len() + 1];
    for &x in a {
        for (j, &y) in b.iter().enumerate() {
            cur[j + 1] = if x == y {
                prev[j] + 1
            } else {
                prev[j + 1].max(cur[j])
            };
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// Dice similarity of two encoding streams: `2*LCS / (|a| + |b|)`. 1.0 only when the two streams are
/// identical. Either stream empty (an undecodable window) scores 0.0: an absence of evidence is not a
/// match. A single inserted or removed instruction stays high instead of collapsing.
#[must_use]
pub(super) fn encoding_similarity(a: &[u64], b: &[u64]) -> f64 {
    let total = a.len() + b.len();
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    dice(lcs_len(a, b), total)
}

/// How many leading encoding tokens of the reference to require an exact match on before a candidate
/// window is scored in full. The reference's first few instructions are its per-instance signature
/// (the registers and operand sizes the AOB fixes); requiring them prunes the superset scan from every
/// code byte to the handful of windows that share that signature, and excludes the siblings that
/// differ in the prologue (`mov al` where the true site has `mov bl`). Capped at the stream length.
const PREFIX_GATE: usize = 4;

/// The best encoding match for `reference` among the candidate code windows of `img`, found by a
/// prefix-prefiltered superset scan. Returns the winning RVA, its similarity, and the best similarity of
/// any other window at least 16 bytes away (the runner-up, for a uniqueness margin; a tie shows as no
/// margin at all).
///
/// The candidate set is *every* code byte offset, not the single-phase instruction lattice: a
/// vtable-reached mid-function target is frequently off that lattice (an upstream data island shifts
/// the global phase), so the lattice silently excludes the true site. The first-instruction prefilter
/// keeps the superset scan cheap by recognising the first instructions from a few bytes and only fully
/// scoring the few windows whose leading encoding matches the reference's. `None` when nothing qualifies, or when two distinct windows match perfectly, which settles that no
/// single one can be meant.
#[must_use]
pub(super) fn best_encoding_match(
    img: &ImageInput,
    reference: &Reference,
) -> Option<(usize, f64, f64)> {
    // Arch-agnostic: the stream is decoded at the image's own bitness and operand VALUES are masked,
    // so it fingerprints x86 and x64 the same way (a RIP-relative displacement is masked out, not a
    // false difference). The mis-resolution gates the caller applies (similarity, uniqueness margin,
    // mutual consistency) are arch-neutral too, so enabling x64 cannot produce a confident wrong match.
    let (first, second) = (reference.leading.first()?, reference.leading.get(1));
    // Whether the window at `at` can start with the reference's leading tokens. Past the end of the piece
    // there is nothing to look at, and the window is left to be decoded.
    let promising = |code: &[u8], at: usize| {
        first.length_at(code, at).is_some_and(|len| {
            second.is_none_or(|second| {
                code.len() < at + len + MAX_INSTR || second.length_at(code, at + len).is_some()
            })
        })
    };

    // A window scoring below the final runner-up changes nothing, so what one piece finds as its own
    // runner-up spares the others from finishing windows that cannot reach it.
    let floor = AtomicU64::new(0f64.to_bits());
    let shared_floor = || f64::from_bits(floor.load(Ordering::Relaxed));
    let run = |prune: bool| {
        let scored = img.scan_code(2 * MAX_INSTR, |rva, bytes, accept| {
            let mut own = Race::default();
            let mut found: Vec<(usize, f64)> = Vec::new();
            first.openings.each(bytes, accept, |off| {
                if !promising(bytes, off) {
                    return;
                }
                let least = if prune { shared_floor() } else { 0.0 };
                if least >= 1.0 {
                    return;
                }
                if let Some(similarity) = reference.score(img, rva + off, least) {
                    found.push((rva + off, similarity));
                    own.enter(rva + off, similarity);
                    if own.runner_up > least {
                        // Scores are never negative, and such floats order the same way as their bits.
                        floor.fetch_max(own.runner_up.to_bits(), Ordering::Relaxed);
                    }
                }
            });
            found
        });
        let mut race = Race::default();
        for (rva, similarity) in scored.into_iter().flatten() {
            race.enter(rva, similarity);
        }
        race
    };
    let mut outcome = run(true);
    // Only a chain of near-duplicate leaders can make that guess too high; then score everything.
    if outcome.runner_up < shared_floor() {
        outcome = run(false);
    }
    let (rva, similarity) = outcome.best?;
    (outcome.runner_up < 1.0).then_some((rva, similarity, outcome.runner_up))
}

/// The best window so far and the best score of any other one far enough away to be a rival, updated in
/// address order.
#[derive(Default)]
struct Race {
    best: Option<(usize, f64)>,
    runner_up: f64,
}

impl Race {
    fn enter(&mut self, rva: usize, similarity: f64) {
        const MIN_DISTINCT_GAP: usize = 16;
        let Some((best_rva, best)) = self.best else {
            self.best = Some((rva, similarity));
            return;
        };
        if best_rva.abs_diff(rva) >= MIN_DISTINCT_GAP {
            self.runner_up = self.runner_up.max(similarity.min(best));
        }
        if similarity > best {
            self.best = Some((rva, similarity));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{BufferSource, Region};
    use crate::pattern::Arch;
    use crate::sigmaker::types::ImageInput;

    fn img_arch<'a>(src: &'a BufferSource, base: usize, size: usize, arch: Arch) -> ImageInput<'a> {
        ImageInput {
            label: "t".into(),
            source: src,
            base,
            size,
            code_regions: vec![Region { base, size }],
            regions: vec![Region { base, size }],
            import: None,
            arch,
            code_hash: 0,
            packed: false,
            pack_reasons: Vec::new(),
            reloc: None,
            index: Default::default(),
        }
    }
    fn img<'a>(src: &'a BufferSource, base: usize, size: usize) -> ImageInput<'a> {
        img_arch(src, base, size, Arch::X86)
    }

    #[test]
    fn register_and_disp_size_separate_two_siblings() {
        // Same mnemonic stream, differing only as the real siblings do: `mov bl,imm8` vs `mov al,imm8`
        // (register) and `lea esi,[ebp+disp8]` vs `lea esi,[ebp+disp32]` (displacement size).
        let truth = vec![
            0xB3, 0xFF, // mov bl, 0xFF
            0x8D, 0x75, 0xC4, // lea esi, [ebp-0x3C]   (disp8)
            0xC3, // ret
        ];
        let sibling = vec![
            0xB0, 0xFF, // mov al, 0xFF            (different register)
            0x8D, 0xB5, 0xF0, 0xFD, 0xFF, 0xFF, // lea esi, [ebp-0x210] (disp32)
            0xC3, // ret
        ];
        let bt = BufferSource::new(0x1000, truth);
        let bs = BufferSource::new(0x1000, sibling);
        let st = encoding_stream(&img(&bt, 0x1000, 6), 0);
        let ss = encoding_stream(&img(&bs, 0x1000, 9), 0);
        assert_ne!(
            st[0], ss[0],
            "register difference must change the first token"
        );
        assert_ne!(
            st[1], ss[1],
            "displacement-size difference must change the lea token"
        );
        assert!(
            encoding_similarity(&st, &ss) < 1.0,
            "two siblings must not be a perfect encoding match"
        );
    }

    #[test]
    fn masked_values_do_not_affect_the_encoding() {
        // Identical encoding shape, different immediate and displacement VALUES: the masked values
        // must not change the stream, so these score a perfect match (the volatile bytes the AOB
        // wildcards do not pollute the comparison).
        let a = vec![0xB3, 0x01, 0x8D, 0x75, 0x10, 0xC3]; // mov bl,1 ; lea esi,[ebp+0x10] ; ret
        let b = vec![0xB3, 0x7F, 0x8D, 0x75, 0x20, 0xC3]; // mov bl,0x7f ; lea esi,[ebp+0x20] ; ret
        let ba = BufferSource::new(0x2000, a);
        let bb = BufferSource::new(0x2000, b);
        let sa = encoding_stream(&img(&ba, 0x2000, 6), 0);
        let sb = encoding_stream(&img(&bb, 0x2000, 6), 0);
        assert_eq!(
            sa, sb,
            "masked imm/disp values must not change the encoding stream"
        );
        assert!((encoding_similarity(&sa, &sb) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn best_match_is_unique_when_only_one_window_shares_the_signature() {
        // A buffer with one copy of the reference signature and a sibling that differs in the first
        // token: the prefix prefilter excludes the sibling, so the match is unique.
        let mut data = vec![
            0xB3, 0xFF, 0x83, 0xEC, 0x10, 0x8B, 0xFC, 0x8D, 0x75, 0xC4, 0xC3, // reference
        ];
        data.resize(0x40, 0x90);
        // a sibling: mov al instead of mov bl, same rest
        data.extend_from_slice(&[
            0xB0, 0xFF, 0x83, 0xEC, 0x10, 0x8B, 0xFC, 0x8D, 0x75, 0xC4, 0xC3,
        ]);
        data.resize(0x80, 0x90);
        let src = BufferSource::new(0x1000, data);
        let image = img(&src, 0x1000, 0x80);
        let (rva, sim, runner) =
            best_encoding_match(&image, &Reference::new(&image, 0)).expect("a match");
        assert_eq!(rva, 0, "the reference window itself is the best match");
        assert!((sim - 1.0).abs() < 1e-9);
        assert_eq!(runner, 0.0, "only one window shares the leading signature");
    }

    #[test]
    fn matches_an_x64_function_by_encoding_fingerprint() {
        // #12: the encoding-fingerprint anchor is arch-agnostic, so it relocates x64 targets too. A
        // buffer holding one copy of an x64 reference signature plus a sibling that differs only in the
        // first instruction's source register: the prefix prefilter drops the sibling, so the x64 match
        // is unique. Validated synthetically because no x64 MapleStory client exists to measure against;
        // the value-masking means the RIP-relative displacement (the `05 10 00 00 00` below) does not
        // perturb the fingerprint.
        let mut data = vec![
            0x48, 0x89, 0xE5, // mov rbp, rsp
            0x48, 0x83, 0xEC, 0x20, // sub rsp, 0x20
            0x8B, 0x45, 0x08, // mov eax, [rbp+8]
            0x48, 0x8B, 0x05, 0x10, 0x00, 0x00,
            0x00, // mov rax, [rip+0x10]  (masked displacement)
            0xC3, // ret
        ];
        data.resize(0x40, 0x90);
        data.extend_from_slice(&[
            0x48, 0x89, 0xD5, // mov rbp, rdx  (different source register: prefilter drops it)
            0x48, 0x83, 0xEC, 0x20, 0x8B, 0x45, 0x08, 0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00,
            0xC3,
        ]);
        data.resize(0x80, 0x90);
        let src = BufferSource::new(0x1000, data);
        let image = img_arch(&src, 0x1000, 0x80, Arch::X64);
        let reference = Reference::new(&image, 0);
        assert!(
            reference.tokens().len() >= 4,
            "x64 reference should decode to several tokens"
        );
        let (rva, sim, runner) =
            best_encoding_match(&image, &reference).expect("an x64 encoding match");
        assert_eq!(rva, 0, "the reference window itself is the best x64 match");
        assert!((sim - 1.0).abs() < 1e-9);
        assert_eq!(
            runner, 0.0,
            "only one window shares the leading x64 signature"
        );
    }

    #[test]
    fn the_opcode_filter_admits_every_instruction_the_decoder_produces() {
        let mut rng = 0x0123_4567_89AB_CDEFu64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for arch in [Arch::X86, Arch::X64] {
            let mut filters: std::collections::HashMap<Mnemonic, OpcodeFilter> =
                std::collections::HashMap::new();
            // Every pair of leading bytes, and longer openings built from prefixes and escapes, each
            // followed by random operands.
            let openings = [
                &[][..],
                &[0x66],
                &[0xF3],
                &[0xF2, 0x48],
                &[0x0F],
                &[0x66, 0x0F],
                &[0x0F, 0x38],
                &[0x66, 0x0F, 0x3A],
                &[0x2E, 0xF0],
                &[0x48],
                &[0x0F, 0x0F, 0xC1],
            ];
            for opening in openings {
                for pair in 0..=u16::MAX {
                    if !opening.is_empty() && next() % 4 != 0 {
                        continue;
                    }
                    let mut bytes = opening.to_vec();
                    bytes.extend_from_slice(&pair.to_be_bytes());
                    bytes.extend_from_slice(&next().to_le_bytes());
                    bytes.extend_from_slice(&next().to_le_bytes());
                    let instr = Decoder::new(bitness(arch), &bytes, DecoderOptions::NONE).decode();
                    if instr.is_invalid() {
                        continue;
                    }
                    let filter = filters
                        .entry(instr.mnemonic())
                        .or_insert_with(|| OpcodeFilter::new(instr.mnemonic(), arch));
                    assert!(
                        filter.admits(&bytes),
                        "{arch:?} {:02X?} is {:?}",
                        &bytes[..instr.len()],
                        instr.code()
                    );
                }
            }
            assert!(filters.len() > 500, "only {} mnemonics", filters.len());
        }
    }

    // The definition the filtered, early-exiting scan has to reproduce: decode at every offset, score
    // every window that shares the leading tokens, and compare them in address order.
    fn by_definition(img: &ImageInput, reference: &[u64]) -> Option<(usize, f64, f64)> {
        let gate = &reference[..PREFIX_GATE.min(reference.len())];
        let mut best: Option<(usize, f64)> = None;
        let mut runner_up = 0.0f64;
        for rva in 0..img.code_regions[0].size {
            let stream = encoding_stream(img, rva);
            if !stream.starts_with(gate) {
                continue;
            }
            let sim = encoding_similarity(reference, &stream);
            match best {
                Some((at, top)) if sim > top => {
                    if at.abs_diff(rva) >= 16 {
                        runner_up = runner_up.max(top);
                    }
                    best = Some((rva, sim));
                }
                Some((at, _)) if at.abs_diff(rva) >= 16 => runner_up = runner_up.max(sim),
                Some(_) => {}
                None => best = Some((rva, sim)),
            }
        }
        best.filter(|_| runner_up < 1.0)
            .map(|(rva, sim)| (rva, sim, runner_up))
    }

    // Bytes that are mostly prefixes and opcodes of the instruction looked for, so that every way the
    // tables take, and every byte of the filter, comes up with and without a match.
    #[test]
    fn the_token_table_agrees_with_the_decoder_at_every_offset() {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut random = move |n: usize| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng >> 20) as usize % n
        };
        let samples: [(Arch, &[&[u8]]); 2] = [
            (
                Arch::X64,
                &[
                    &[0x48, 0x89, 0x5C, 0x24, 0x08],                // mov [rsp+8], rbx
                    &[0x48, 0x8B, 0xC1],                            // mov rax, rcx
                    &[0x66, 0x41, 0x89, 0x4D, 0x10],                // mov [r13+10h], cx
                    &[0x40, 0x53],                                  // push rbx
                    &[0x4C, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00],    // lea r8, [rip+10h]
                    &[0x0F, 0xB6, 0x41, 0x08],                      // movzx eax, byte ptr [rcx+8]
                    &[0xF3, 0x0F, 0x10, 0x40, 0x04],                // movss xmm0, [rax+4]
                    &[0xC5, 0xF8, 0x10, 0x01],                      // vmovups xmm0, [rcx]
                    &[0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0], // mov rax, gs:[58h]
                    &[0xF0, 0xFF, 0x41, 0x08],                      // lock inc dword ptr [rcx+8]
                    &[0x67, 0x8B, 0x01],                            // mov eax, [ecx]
                    &[0x48, 0xA5],                                  // movsq
                    &[0xE8, 0x10, 0x00, 0x00, 0x00],                // call
                    &[0xC3],                                        // ret
                ],
            ),
            (
                Arch::X86,
                &[
                    &[0x55],                                        // push ebp
                    &[0x8B, 0xEC],                                  // mov ebp, esp
                    &[0x64, 0xA1, 0x00, 0x00, 0x00, 0x00],          // mov eax, fs:[0]
                    &[0x83, 0xEC, 0x20],                            // sub esp, 20h
                    &[0x66, 0x8B, 0x45, 0x08],                      // mov ax, [ebp+8]
                    &[0x40],                                        // inc eax
                    &[0xC4, 0x01],                                  // les eax, [ecx]
                    &[0xD9, 0xC0],                                  // fld st(0)
                    &[0x3E, 0xFF, 0x24, 0x85, 0x00, 0x10, 0x40, 0], // jmp [eax*4+401000h]
                ],
            ),
        ];
        const PREFIXES: [u8; 11] = [
            0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3,
        ];
        for (arch, instructions) in samples {
            for sample in instructions {
                let instr = Decoder::new(bitness(arch), sample, DecoderOptions::NONE).decode();
                assert!(!instr.is_invalid(), "{sample:02X?}");
                let table = TokenTable::new(&instr, arch);
                let mut code: Vec<u8> = Vec::new();
                while code.len() < 40_000 {
                    match random(8) {
                        0 | 1 => code.push(PREFIXES[random(PREFIXES.len())]),
                        2 => code.push(0x40 | random(16) as u8),
                        3 => code.push(random(256) as u8),
                        4 => code.extend(std::iter::repeat_n(PREFIXES[random(6)], random(18))),
                        // The instruction itself, whole, changed in one place, or cut off.
                        5 => code.extend_from_slice(sample),
                        6 => {
                            let at = code.len() + random(sample.len());
                            code.extend_from_slice(sample);
                            code[at] = random(256) as u8;
                        }
                        _ => code.extend_from_slice(&sample[..random(sample.len() + 1)]),
                    }
                }
                let mut visited = vec![false; code.len()];
                table
                    .openings
                    .each(&code, code.len(), |at| visited[at] = true);
                let mut matches = 0;
                for (at, visited) in visited.into_iter().enumerate() {
                    let expected = table.decode(&code[at..]);
                    assert_eq!(
                        table.length_at(&code, at),
                        expected,
                        "{instr} at {:02X?}",
                        &code[at..code.len().min(at + MAX_INSTR)]
                    );
                    assert!(visited || expected.is_none(), "{instr} missed at {at}");
                    matches += usize::from(expected.is_some());
                }
                assert!(matches > 1000, "{instr}: {matches}");
            }
        }
    }

    #[test]
    fn the_filtered_scan_finds_what_scoring_every_offset_finds() {
        // Functions of very different lengths assembled from a few openings and bodies, so windows tie,
        // nearly tie, end early at a `ret`, and share an opening without being related.
        let openings: [&[u8]; 6] = [
            &[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x20],
            &[0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20],
            &[0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0xD9],
            &[0x66, 0x89, 0x44, 0x24, 0x10, 0x0F, 0xB6, 0xC1],
            &[0x8B, 0x44, 0x24, 0x04, 0x8B, 0x08, 0x50],
            &[0xF3, 0x0F, 0x10, 0x01, 0xC5, 0xF8, 0x57, 0xC0],
        ];
        let bodies: [&[u8]; 8] = [
            &[0x8B, 0x45, 0x08],
            &[0x33, 0xC0],
            &[0x85, 0xC0, 0x74, 0x05],
            &[0xE8, 1, 0, 0, 0],
            &[0x48, 0x8D, 0x0D, 0, 1, 0, 0],
            &[0x8B, 0x84, 0x88, 0, 1, 0, 0],
            &[0xC7, 0x45, 0xFC, 1, 0, 0, 0],
            &[0x0F, 0x84, 9, 0, 0, 0],
        ];
        let mut rng = 0xA5A5_1234_5678_9ABCu64;
        let mut next = |n: usize| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng % n as u64) as usize
        };
        for arch in [Arch::X86, Arch::X64] {
            let mut code = Vec::new();
            let mut starts = Vec::new();
            while code.len() < 0x3000 {
                starts.push(code.len());
                code.extend_from_slice(openings[next(openings.len())]);
                for _ in 0..[1, 3, 12, 60][next(4)] {
                    code.extend_from_slice(bodies[next(bodies.len())]);
                }
                code.push(0xC3);
                code.extend((0..next(12)).map(|_| next(256) as u8));
            }
            let size = code.len();
            let src = BufferSource::new(0x40_0000, code);
            let image = img_arch(&src, 0x40_0000, size, arch);
            for &rva in starts.iter().step_by(3) {
                let reference = Reference::new(&image, rva);
                assert_eq!(
                    best_encoding_match(&image, &reference),
                    by_definition(&image, reference.tokens()),
                    "{arch:?} {rva:#x} with {} tokens",
                    reference.tokens().len()
                );
            }
        }
    }
}
