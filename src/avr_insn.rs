// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

//! Register, flag and control flow effects of AVR instructions.

use crate::program::Insn;

/// Bit mask of registers. Bit `n` stands for register `rn`.
pub type RegSet = u32;

/// Number of general-purpose registers.
pub const NUM_REGS: usize = 32;

/// Bit mask of all general-purpose registers.
pub const ALL_REGS: RegSet = u32::MAX;

/// Bit mask of a single register.
pub const fn reg_bit(reg: usize) -> RegSet {
    1 << reg
}

/// Bit mask of the register pair `reg`+1:`reg`.
pub const fn pair_bits(reg: usize) -> RegSet {
    3 << reg
}

/// Iterate over the register numbers contained in a [RegSet].
pub fn regs_in(set: RegSet) -> impl Iterator<Item = usize> {
    (0..NUM_REGS).filter(move |r| set & reg_bit(*r) != 0)
}

// Bits in the status register.
pub const FLAG_C: u8 = 1 << 0;
pub const FLAG_Z: u8 = 1 << 1;
pub const FLAG_N: u8 = 1 << 2;
pub const FLAG_V: u8 = 1 << 3;
pub const FLAG_S: u8 = 1 << 4;
pub const FLAG_H: u8 = 1 << 5;
pub const FLAG_T: u8 = 1 << 6;
pub const FLAG_I: u8 = 1 << 7;
pub const ALL_FLAGS: u8 = 0xFF;
const FLAGS_HSVNZC: u8 = FLAG_H | FLAG_S | FLAG_V | FLAG_N | FLAG_Z | FLAG_C;
const FLAGS_SVNZC: u8 = FLAG_S | FLAG_V | FLAG_N | FLAG_Z | FLAG_C;
const FLAGS_SVNZ: u8 = FLAG_S | FLAG_V | FLAG_N | FLAG_Z;

/// I/O register address of the status register (SREG).
const IO_SREG: u32 = 0x3F;

pub fn parse_reg(reg: &str) -> Option<usize> {
    reg.strip_prefix('r')
        .and_then(|r| r.parse::<usize>().ok())
        .filter(|r| *r <= 31)
}

fn parse_num(num: &str) -> Option<u32> {
    if let Some(hex) = num.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()
    } else {
        num.parse().ok()
    }
}

pub fn parse_imm(imm: &str) -> Option<u8> {
    parse_num(imm).and_then(|imm| imm.try_into().ok())
}

/// The operands of an instruction.
/// Instructions without operands have no operands here.
pub fn operands(insn: &Insn) -> Vec<&str> {
    insn.ops()
        .iter()
        .map(String::as_str)
        .filter(|op| !op.is_empty())
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Flow {
    /// Continue with the next instruction.
    Next,
    /// Unconditional jump to a label.
    Jump(String),
    /// Conditional jump to a label. Otherwise continue with the next instruction.
    Branch(String),
    /// Conditionally skip the next instruction.
    Skip,
    /// Call of a function. Control returns to the next instruction.
    Call(String),
    /// Call of an unknown function.
    CallIndirect,
    /// Return from the function or interrupt.
    Return,
    /// Jump to an unknown location.
    JumpIndirect,
}

#[derive(Clone, Debug)]
pub struct Effects {
    /// Registers that are read.
    pub uses: RegSet,
    /// Registers that are written.
    pub defs: RegSet,
    /// Status flags that are read.
    pub flags_use: u8,
    /// Status flags that are written.
    pub flags_def: u8,
    /// Control flow of the instruction.
    pub flow: Flow,
    /// The instruction is not understood. It might do anything.
    pub unknown: bool,
}

impl Effects {
    pub fn none() -> Self {
        Self {
            uses: 0,
            defs: 0,
            flags_use: 0,
            flags_def: 0,
            flow: Flow::Next,
            unknown: false,
        }
    }

    pub fn unknown() -> Self {
        Self {
            uses: ALL_REGS,
            defs: ALL_REGS,
            flags_use: ALL_FLAGS,
            flags_def: ALL_FLAGS,
            unknown: true,
            ..Self::none()
        }
    }

    /// Registers that are unconditionally overwritten.
    pub fn kills(&self) -> RegSet {
        if self.unknown { 0 } else { self.defs }
    }

    /// Status flags that are unconditionally overwritten.
    pub fn flag_kills(&self) -> u8 {
        if self.unknown { 0 } else { self.flags_def }
    }
}

fn pointer_pair(ptr: char) -> Option<usize> {
    match ptr {
        'X' => Some(26),
        'Y' => Some(28),
        'Z' => Some(30),
        _ => None,
    }
}

/// Parse `X`, `X+`, `-X`, `Y`, ...
/// Returns the pointer register pair and whether it is modified.
fn parse_pointer(op: &str) -> Option<(usize, bool)> {
    let (ptr, modified) = if let Some(ptr) = op.strip_prefix('-') {
        (ptr, true)
    } else if let Some(ptr) = op.strip_suffix('+') {
        (ptr, true)
    } else {
        (op, false)
    };
    let mut chars = ptr.chars();
    let (Some(ptr), None) = (chars.next(), chars.next()) else {
        return None;
    };
    Some((pointer_pair(ptr)?, modified))
}

/// Parse `Y+q` and `Z+q`.
fn parse_pointer_disp(op: &str) -> Option<usize> {
    let (ptr, disp) = op.split_once('+')?;
    parse_num(disp)?;
    match ptr {
        "Y" => Some(28),
        "Z" => Some(30),
        _ => None,
    }
}

fn branch_flags(name: &str) -> Option<u8> {
    match name {
        "breq" | "brne" => Some(FLAG_Z),
        "brcs" | "brcc" | "brlo" | "brsh" => Some(FLAG_C),
        "brmi" | "brpl" => Some(FLAG_N),
        "brvs" | "brvc" => Some(FLAG_V),
        "brlt" | "brge" => Some(FLAG_S),
        "brhs" | "brhc" => Some(FLAG_H),
        "brts" | "brtc" => Some(FLAG_T),
        "brie" | "brid" => Some(FLAG_I),
        _ => None,
    }
}

fn flag_op_flags(name: &str) -> Option<u8> {
    match name {
        "sec" | "clc" => Some(FLAG_C),
        "sez" | "clz" => Some(FLAG_Z),
        "sen" | "cln" => Some(FLAG_N),
        "sev" | "clv" => Some(FLAG_V),
        "ses" | "cls" => Some(FLAG_S),
        "seh" | "clh" => Some(FLAG_H),
        "set" | "clt" => Some(FLAG_T),
        "sei" | "cli" => Some(FLAG_I),
        _ => None,
    }
}

pub fn decode(insn: &Insn) -> Effects {
    if insn.is_commented_out() {
        Effects::none()
    } else {
        decode_ops(insn.name(), &operands(insn)).unwrap_or_else(Effects::unknown)
    }
}

fn decode_ops(name: &str, ops: &[&str]) -> Option<Effects> {
    let reg = |i: usize| ops.get(i).and_then(|op| parse_reg(op));
    let label = |i: usize| ops.get(i).map(|op| op.to_string());
    let mut e = Effects::none();

    if let Some(flags) = branch_flags(name) {
        if ops.len() != 1 {
            return None;
        }
        e.flags_use = flags;
        e.flow = Flow::Branch(label(0)?);
        return Some(e);
    }

    match (name, ops.len()) {
        ("" | "nop" | "wdr" | "sleep" | "break", 0) => (),

        ("add" | "adc" | "sub" | "sbc" | "and" | "or" | "eor" | "cp" | "cpc", 2) => {
            let (d, s) = (reg(0)?, reg(1)?);
            // The result of x-x and x^x doesn't depend on x.
            let independent = d == s && matches!(name, "eor" | "sub");
            e.uses = if independent {
                0
            } else {
                reg_bit(d) | reg_bit(s)
            };
            if !matches!(name, "cp" | "cpc") {
                e.defs = reg_bit(d);
            }
            e.flags_def = if matches!(name, "and" | "or" | "eor") {
                FLAGS_SVNZ
            } else {
                FLAGS_HSVNZC
            };
            e.flags_use = match name {
                "adc" => FLAG_C,
                "sbc" | "cpc" => FLAG_C | FLAG_Z,
                _ => 0,
            };
        }

        ("ldi" | "subi" | "sbci" | "andi" | "ori" | "cpi" | "sbr" | "cbr", 2) => {
            let d = reg(0)?;
            if name != "ldi" {
                e.uses = reg_bit(d);
            }
            if name != "cpi" {
                e.defs = reg_bit(d);
            }
            e.flags_def = match name {
                "ldi" => 0,
                "andi" | "ori" | "sbr" | "cbr" => FLAGS_SVNZ,
                _ => FLAGS_HSVNZC,
            };
            if name == "sbci" {
                e.flags_use = FLAG_C | FLAG_Z;
            }
        }

        ("com" | "neg" | "swap" | "inc" | "dec" | "asr" | "lsr" | "ror" | "lsl" | "rol", 1) => {
            let d = reg(0)?;
            e.uses = reg_bit(d);
            e.defs = reg_bit(d);
            e.flags_def = match name {
                "swap" => 0,
                "inc" | "dec" => FLAGS_SVNZ,
                "neg" | "lsl" | "rol" => FLAGS_HSVNZC,
                _ => FLAGS_SVNZC,
            };
            if matches!(name, "ror" | "rol") {
                e.flags_use = FLAG_C;
            }
        }

        ("clr", 1) => {
            e.defs = reg_bit(reg(0)?);
            e.flags_def = FLAGS_SVNZ;
        }

        ("ser", 1) => {
            e.defs = reg_bit(reg(0)?);
        }

        ("tst", 1) => {
            e.uses = reg_bit(reg(0)?);
            e.flags_def = FLAGS_SVNZ;
        }

        ("mov", 2) => {
            e.defs = reg_bit(reg(0)?);
            e.uses = reg_bit(reg(1)?);
        }

        ("movw", 2) => {
            let (d, s) = (reg(0)?, reg(1)?);
            if d % 2 != 0 || s % 2 != 0 {
                return None;
            }
            e.defs = pair_bits(d);
            e.uses = pair_bits(s);
        }

        ("adiw" | "sbiw", 2) => {
            let d = reg(0)?;
            if !matches!(d, 24 | 26 | 28 | 30) {
                return None;
            }
            e.defs = pair_bits(d);
            e.uses = pair_bits(d);
            e.flags_def = FLAGS_SVNZC;
        }

        ("mul" | "muls" | "mulsu" | "fmul" | "fmuls" | "fmulsu", 2) => {
            e.uses = reg_bit(reg(0)?) | reg_bit(reg(1)?);
            e.defs = reg_bit(0) | reg_bit(1);
            e.flags_def = FLAG_Z | FLAG_C;
        }

        ("push", 1) => {
            e.uses = reg_bit(reg(0)?);
        }

        ("pop", 1) => {
            e.defs = reg_bit(reg(0)?);
        }

        ("bst", 2) => {
            e.uses = reg_bit(reg(0)?);
            e.flags_def = FLAG_T;
        }

        ("bld", 2) => {
            e.uses = reg_bit(reg(0)?);
            e.defs = reg_bit(reg(0)?);
            e.flags_use = FLAG_T;
        }

        ("lds", 2) => {
            e.defs = reg_bit(reg(0)?);
        }

        ("sts", 2) => {
            e.uses = reg_bit(reg(1)?);
        }

        ("ld", 2) => {
            let (ptr, modified) = parse_pointer(ops[1])?;
            e.uses = pair_bits(ptr);
            e.defs = reg_bit(reg(0)?) | if modified { pair_bits(ptr) } else { 0 };
        }

        ("st", 2) => {
            let (ptr, modified) = parse_pointer(ops[0])?;
            e.uses = pair_bits(ptr) | reg_bit(reg(1)?);
            e.defs = if modified { pair_bits(ptr) } else { 0 };
        }

        ("ldd", 2) => {
            e.uses = pair_bits(parse_pointer_disp(ops[1])?);
            e.defs = reg_bit(reg(0)?);
        }

        ("std", 2) => {
            e.uses = pair_bits(parse_pointer_disp(ops[0])?) | reg_bit(reg(1)?);
        }

        ("lpm" | "elpm", 0) => {
            e.uses = pair_bits(30);
            e.defs = reg_bit(0);
        }

        ("lpm" | "elpm", 2) => {
            let (ptr, modified) = parse_pointer(ops[1])?;
            if ptr != 30 {
                return None;
            }
            e.uses = pair_bits(30);
            e.defs = reg_bit(reg(0)?) | if modified { pair_bits(30) } else { 0 };
        }

        ("in", 2) => {
            e.defs = reg_bit(reg(0)?);
            if parse_num(ops[1])? == IO_SREG {
                e.flags_use = ALL_FLAGS;
            }
        }

        ("out", 2) => {
            e.uses = reg_bit(reg(1)?);
            if parse_num(ops[0])? == IO_SREG {
                e.flags_def = ALL_FLAGS;
            }
        }

        ("sbi" | "cbi", 2) => (),

        (
            "sec" | "clc" | "sez" | "clz" | "sen" | "cln" | "sev" | "clv" | "ses" | "cls" | "seh"
            | "clh" | "set" | "clt" | "sei" | "cli",
            0,
        ) => {
            e.flags_def = flag_op_flags(name)?;
        }

        ("bset" | "bclr", 1) => {
            e.flags_def = 1_u8.checked_shl(parse_num(ops[0])?)?;
        }

        ("rjmp" | "jmp", 1) => {
            e.flow = Flow::Jump(label(0)?);
        }

        ("rcall" | "call", 1) => {
            e.flow = Flow::Call(label(0)?);
            e.uses = ALL_REGS;
        }

        ("icall" | "eicall", 0) => {
            e.flow = Flow::CallIndirect;
            e.uses = ALL_REGS;
        }

        ("ijmp" | "eijmp", 0) => {
            e.flow = Flow::JumpIndirect;
        }

        ("ret" | "reti", 0) => {
            e.flow = Flow::Return;
        }

        ("brbs" | "brbc", 2) => {
            e.flags_use = 1_u8.checked_shl(parse_num(ops[0])?)?;
            e.flow = Flow::Branch(label(1)?);
        }

        ("cpse", 2) => {
            e.uses = reg_bit(reg(0)?) | reg_bit(reg(1)?);
            e.flow = Flow::Skip;
        }

        ("sbrc" | "sbrs", 2) => {
            e.uses = reg_bit(reg(0)?);
            e.flow = Flow::Skip;
        }

        ("sbic" | "sbis", 2) => {
            e.flow = Flow::Skip;
        }

        _ => {
            eprintln!("Unknown instruction: {} with {} operands", name, ops.len());
            return None;
        }
    }
    Some(e)
}

// vim: ts=4 sw=4 expandtab
