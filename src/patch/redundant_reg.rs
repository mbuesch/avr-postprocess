// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

//! Remove register operations that don't change the result of the program.
//!
//! This step works on every function (and ISR) on its own:
//!
//! - Redundant moves and loads: A forward data flow analysis tracks which registers
//!   hold known constants or copies of each other.
//!   Instructions that write a value into a register that already has this value
//!   are commented out.
//!   Reads of registers that are known to be zero are redirected to the zero register r1,
//!   which in turn makes the instructions that set up those registers obsolete.
//!   Two loads of immediate values into a register pair are replaced by a `movw`,
//!   if some other register pair already holds the values.
//! - Dead register writes: A backward liveness analysis finds instructions
//!   whose result in registers and status flags is never read.
//! - Register copies: Instructions read the source of a copy instead of the copy,
//!   if that makes the copy dead.
//! - Compare with zero after a logical operation on the same register.
//! - Registers that an ISR saves on the stack,
//!   but that neither the isr nor the functions it calls modify.

use crate::{
    abi::{CALL_CLOBBERED, ZERO_REG},
    avr_insn::{
        ALL_FLAGS, ALL_REGS, Effects, FLAG_C, FLAG_H, Flow, RegSet, decode, operands, pair_bits,
        parse_imm, parse_reg, reg_bit, regs_in, NUM_REGS,
    },
    program::{CodeSection, Insn, InsnPatch, Part, Program},
};
use anyhow::{self as ah, format_err as err};
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Copy, Clone, PartialEq, Eq)]
enum Kind {
    /// A function that follows the calling convention.
    Function,
    /// An interrupt service routine.
    Isr,
}

fn part_kind(part: &Part) -> Option<Kind> {
    if part.patch().is_some() {
        None
    } else if part
        .name()
        .strip_prefix("__vector_")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    {
        Some(Kind::Isr)
    } else if part.demangled().starts_with('_') {
        // Runtime support code. This doesn't follow the calling convention.
        None
    } else {
        Some(Kind::Function)
    }
}

/// The instructions of the part with all patches applied.
fn effective_insns(part: &Part) -> Vec<&Insn> {
    let part = part.patch().map_or(part, |patch| patch.part());
    part.insns()
        .iter()
        .flat_map(|insn| match insn.patch() {
            Some(patch) => patch.insns().iter().collect(),
            None => vec![insn],
        })
        .collect()
}

#[allow(clippy::match_like_matches_macro)]
fn is_removable(insn: &Insn, eff: &Effects) -> bool {
    if eff.unknown {
        return false;
    }
    match insn.name() {
        "add" | "adc" | "sub" | "sbc" | "and" | "or" | "eor" | "cp" | "cpc" => true,
        "ldi" | "subi" | "sbci" | "andi" | "ori" | "cpi" | "sbr" | "cbr" => true,
        "com" | "neg" | "swap" | "inc" | "dec" | "asr" | "lsr" | "ror" | "lsl" | "rol" => true,
        "clr" => true,
        "ser" => true,
        "tst" => true,
        "mov" => true,
        "movw" => true,
        "adiw" | "sbiw" => true,
        _ => false,
    }
}

/// Labels of each part that are referenced from outside of the normal control flow of the part.
/// That is: From other parts, or from anything but a jump or branch.
fn external_refs(text: &CodeSection) -> Vec<HashSet<String>> {
    let parts = text.parts();
    let mut owner = HashMap::new();
    for (p, part) in parts.iter().enumerate() {
        owner.insert(part.name(), p);
        for insn in effective_insns(part) {
            if let Some(label) = insn.label() {
                owner.insert(label, p);
            }
        }
    }
    let mut refs = vec![HashSet::new(); parts.len()];
    for (q, part) in parts.iter().enumerate() {
        for insn in effective_insns(part) {
            let edge = matches!(decode(insn).flow, Flow::Jump(_) | Flow::Branch(_));
            if insn.is_commented_out() {
                continue;
            }
            for op in insn.ops() {
                for token in op.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                    if let Some(&p) = owner.get(token)
                        && (p != q || !edge)
                    {
                        refs[p].insert(token.to_string());
                    }
                }
            }
        }
    }
    refs
}

/// Control flow can continue behind the last instruction of the part.
fn falls_through(effs: &[Effects]) -> bool {
    effs.last().is_none_or(|eff| {
        matches!(
            eff.flow,
            Flow::Next | Flow::Skip | Flow::Branch(_) | Flow::Call(_) | Flow::CallIndirect
        )
    })
}

/// Parts whose first instruction can be reached by falling through from the previous part.
fn fall_ins(text: &CodeSection) -> Vec<bool> {
    let mut prev_falls_through = false;
    text.parts()
        .iter()
        .map(|part| {
            let effs: Vec<Effects> = effective_insns(part).into_iter().map(decode).collect();
            let falls_in = prev_falls_through;
            // Parts without instructions (deleted parts) don't interrupt the control flow.
            if !effs.is_empty() {
                prev_falls_through = falls_through(&effs);
            }
            falls_in
        })
        .collect()
}

/// Registers that a call of each part may modify.
/// The zero register is not included. It is always restored.
fn clobbers(text: &CodeSection) -> HashMap<String, RegSet> {
    let parts = text.parts();
    let mut part_idx = HashMap::new();
    let mut label_part = HashMap::new();
    for (p, part) in parts.iter().enumerate() {
        part_idx.insert(part.name(), p);
        for insn in effective_insns(part) {
            if let Some(label) = insn.label() {
                label_part.insert(label, p);
            }
        }
    }
    let effs: Vec<Vec<Effects>> = parts
        .iter()
        .map(|part| effective_insns(part).into_iter().map(decode).collect())
        .collect();

    let mut clob: Vec<RegSet> = vec![0; parts.len()];
    loop {
        let mut changed = false;
        for (p, part_effs) in effs.iter().enumerate() {
            let mut set = clob[p];
            for eff in part_effs {
                set |= eff.defs;
                match &eff.flow {
                    Flow::Call(target) => {
                        set |= part_idx
                            .get(target.as_str())
                            .map_or(CALL_CLOBBERED, |&q| clob[q]);
                    }
                    Flow::CallIndirect => set |= CALL_CLOBBERED,
                    Flow::Jump(target) | Flow::Branch(target) => {
                        if let Some(&q) = part_idx.get(target.as_str()) {
                            if q != p {
                                set |= clob[q];
                            }
                        } else if label_part.get(target.as_str()) != Some(&p) {
                            set = ALL_REGS;
                        }
                    }
                    Flow::JumpIndirect => set = ALL_REGS,
                    Flow::Next | Flow::Skip | Flow::Return => (),
                }
            }
            if falls_through(part_effs) && p + 1 < parts.len() {
                set |= clob[p + 1];
            }
            set &= !reg_bit(ZERO_REG);
            if set != clob[p] {
                clob[p] = set;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    parts
        .iter()
        .zip(clob)
        .map(|(part, set)| (part.name().to_string(), set))
        .collect()
}

struct Ctx {
    clobbers: HashMap<String, RegSet>,
}

/// What is known about the values in the registers at one point of the program.
#[derive(Clone, PartialEq, Eq)]
struct State {
    /// Registers with the same class have the same value.
    /// The class is the number of the lowest register in the class.
    class: [u8; NUM_REGS],
    /// The constant value, if known.
    value: [Option<u8>; NUM_REGS],
}

impl State {
    fn unknown() -> Self {
        let mut class = [0; NUM_REGS];
        for (r, c) in class.iter_mut().enumerate() {
            *c = r as u8;
        }
        Self {
            class,
            value: [None; NUM_REGS],
        }
    }

    /// State at the start of a function.
    fn abi_entry() -> Self {
        let mut state = Self::unknown();
        state.set_const(ZERO_REG, 0);
        state
    }

    fn canonicalize(&mut self) {
        let mut leader = [u8::MAX; 2 * NUM_REGS];
        for (r, class) in self.class.iter_mut().enumerate() {
            let leader = &mut leader[*class as usize];
            if *leader == u8::MAX {
                *leader = r as u8;
            }
            *class = *leader;
        }
    }

    fn forget(&mut self, reg: usize) {
        self.value[reg] = None;
        self.class[reg] = (NUM_REGS + reg) as u8;
        self.canonicalize();
    }

    fn set_const(&mut self, reg: usize, val: u8) {
        self.forget(reg);
        self.value[reg] = Some(val);
    }

    fn copy(&mut self, dst: usize, src: usize) {
        if dst != src {
            self.value[dst] = self.value[src];
            self.class[dst] = self.class[src];
            self.canonicalize();
        }
    }

    fn same(&self, a: usize, b: usize) -> bool {
        a == b
            || self.class[a] == self.class[b]
            || (self.value[a].is_some() && self.value[a] == self.value[b])
    }

    /// What is known in both states.
    fn meet(&self, other: &State) -> State {
        let mut res = State::unknown();
        for r in 0..NUM_REGS {
            if self.value[r] == other.value[r] {
                res.value[r] = self.value[r];
            }
            for q in 0..r {
                if self.class[q] == self.class[r] && other.class[q] == other.class[r] {
                    res.class[r] = res.class[q];
                    break;
                }
            }
        }
        res
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Op {
    Add,
    Sub,
    And,
    Or,
    Eor,
}

/// The new value of a register after an instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Res {
    Unchanged,
    Copy(usize),
    Const(u8),
    Unknown,
}

fn binary_result(op: Op, same_reg: bool, dst: Option<u8>, src: Option<u8>) -> Res {
    match (op, same_reg, dst, src) {
        (Op::And | Op::Or, true, _, _) => Res::Unchanged,
        (Op::Eor | Op::Sub, true, _, _) => Res::Const(0),
        (Op::Add | Op::Sub | Op::Or | Op::Eor, _, _, Some(0)) => Res::Unchanged,
        (Op::And, _, _, Some(0xFF)) => Res::Unchanged,
        (Op::And, _, _, Some(0)) => Res::Const(0),
        (Op::Or, _, _, Some(0xFF)) => Res::Const(0xFF),
        (_, _, Some(a), Some(b)) => Res::Const(match op {
            Op::Add => a.wrapping_add(b),
            Op::Sub => a.wrapping_sub(b),
            Op::And => a & b,
            Op::Or => a | b,
            Op::Eor => a ^ b,
        }),
        _ => Res::Unknown,
    }
}

/// The destination register of the instruction and its new value.
/// Returns None for instructions that this doesn't apply to.
fn reg_result(name: &str, ops: &[&str], state: &State) -> Option<(usize, Res)> {
    let dst = parse_reg(ops.first()?)?;
    let dst_val = state.value[dst];
    let src_reg = || ops.get(1).and_then(|op| parse_reg(op));
    let src_imm = || ops.get(1).and_then(|op| parse_imm(op));
    let reg_op = |op| {
        let src = src_reg()?;
        Some(binary_result(op, src == dst, dst_val, state.value[src]))
    };
    let imm_op = |op| Some(binary_result(op, false, dst_val, src_imm()));
    let unary_op = |f: fn(u8) -> u8| dst_val.map_or(Res::Unknown, |v| Res::Const(f(v)));

    let res = match name {
        "mov" => match src_reg()? {
            src if src == dst => Res::Unchanged,
            src => Res::Copy(src),
        },
        "ldi" => src_imm().map_or(Res::Unknown, Res::Const),
        "ser" => Res::Const(0xFF),
        "clr" => Res::Const(0),
        "add" => reg_op(Op::Add)?,
        "sub" => reg_op(Op::Sub)?,
        "and" => reg_op(Op::And)?,
        "or" => reg_op(Op::Or)?,
        "eor" => reg_op(Op::Eor)?,
        "subi" => imm_op(Op::Sub)?,
        "andi" => imm_op(Op::And)?,
        "ori" => imm_op(Op::Or)?,
        "com" => unary_op(|v| !v),
        "neg" => unary_op(|v| 0_u8.wrapping_sub(v)),
        "swap" => unary_op(|v| v.rotate_left(4)),
        "inc" => unary_op(|v| v.wrapping_add(1)),
        "dec" => unary_op(|v| v.wrapping_sub(1)),
        _ => return None,
    };
    Some((dst, res))
}

/// Registers of `movw` destination and source pair.
fn movw_regs(ops: &[&str]) -> Option<(usize, usize)> {
    Some((parse_reg(ops.first()?)?, parse_reg(ops.get(1)?)?))
}

/// The instruction doesn't change any register.
fn is_noop(insn: &Insn, state: &State) -> bool {
    let ops = operands(insn);
    if insn.name() == "movw" {
        return movw_regs(&ops).is_some_and(|(d, s)| state.same(d, s) && state.same(d + 1, s + 1));
    }
    match reg_result(insn.name(), &ops, state) {
        Some((_, Res::Unchanged)) => true,
        Some((dst, Res::Copy(src))) => state.same(dst, src),
        Some((dst, Res::Const(val))) => state.value[dst] == Some(val),
        Some((_, Res::Unknown)) | None => false,
    }
}

/// Update the state with the effects of an instruction.
fn transfer(state: &mut State, insn: &Insn, eff: &Effects, ctx: &Ctx) {
    let clobbered = match &eff.flow {
        Flow::Call(target) => {
            CALL_CLOBBERED | ctx.clobbers.get(target).copied().unwrap_or_default()
        }
        Flow::CallIndirect => CALL_CLOBBERED,
        _ => 0,
    };
    if clobbered != 0 {
        for r in regs_in(clobbered & !reg_bit(ZERO_REG)) {
            state.forget(r);
        }
        return;
    }
    if eff.unknown {
        *state = State::unknown();
        return;
    }

    let ops = operands(insn);
    if insn.name() == "movw"
        && let Some((d, s)) = movw_regs(&ops)
    {
        state.copy(d, s);
        state.copy(d + 1, s + 1);
    } else if let Some((dst, res)) = reg_result(insn.name(), &ops, state) {
        match res {
            Res::Unchanged => (),
            Res::Copy(src) => state.copy(dst, src),
            Res::Const(val) => {
                if state.value[dst] != Some(val) {
                    state.set_const(dst, val);
                }
            }
            Res::Unknown => state.forget(dst),
        }
    } else {
        for r in regs_in(eff.defs) {
            state.forget(r);
        }
    }
}

#[derive(Copy, Clone, Default, PartialEq, Eq)]
struct Live {
    regs: RegSet,
    flags: u8,
}

/// Control flow graph of a function. One node per instruction.
struct Cfg {
    effs: Vec<Effects>,
    /// The instruction is conditionally skipped by the previous instruction.
    pinned: Vec<bool>,
    /// Successors inside of the function.
    succ: Vec<Vec<usize>>,
    /// Control flow can leave the function, or the target is unknown.
    exits: Vec<bool>,
    /// Control flow can arrive here from somewhere that is not in the graph.
    forced: Vec<bool>,
    /// What is live after a return.
    ret_live: Live,
}

impl Cfg {
    fn live_out(&self, i: usize, live_in: &[Live]) -> Live {
        if self.exits[i] {
            return if self.effs[i].flow == Flow::Return {
                self.ret_live
            } else {
                Live {
                    regs: ALL_REGS,
                    flags: ALL_FLAGS,
                }
            };
        }
        let mut live = Live::default();
        for &s in &self.succ[i] {
            live.regs |= live_in[s].regs;
            live.flags |= live_in[s].flags;
        }
        live
    }

    /// What is live after each instruction.
    fn liveness(&self) -> Vec<Live> {
        let n = self.effs.len();
        let mut live_in = vec![Live::default(); n];
        loop {
            let mut changed = false;
            for i in (0..n).rev() {
                let out = self.live_out(i, &live_in);
                let eff = &self.effs[i];
                let new = Live {
                    regs: (out.regs & !eff.kills()) | eff.uses,
                    flags: (out.flags & !eff.flag_kills()) | eff.flags_use,
                };
                if new != live_in[i] {
                    live_in[i] = new;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        (0..n).map(|i| self.live_out(i, &live_in)).collect()
    }
}

struct Node {
    insn: Insn,
    /// Index of the original instruction in the part.
    origin: usize,
}

struct PartIr {
    name: String,
    kind: Kind,
    nodes: Vec<Node>,
    /// The text of the instructions that each original instruction was before the optimization.
    orig: Vec<Vec<String>>,
    ext_labels: HashSet<String>,
    /// The first instruction can be reached by falling through from the previous part.
    entry_forced: bool,
}

/// The indices of the operands of an instruction that are only read as a register.
/// Any other register can be read there instead.
fn source_operands(name: &str) -> &'static [usize] {
    match name {
        "mov" | "movw" | "add" | "adc" | "sub" | "sbc" | "and" | "or" | "eor" | "cp" | "cpc"
        | "sts" | "st" | "std" | "out" => &[1],
        "cpse" | "mul" => &[0, 1],
        "push" | "sbrc" | "sbrs" | "bst" => &[0],
        _ => &[],
    }
}

/// Make the instruction read `src` instead of the copy `dst` of it.
/// Returns the unmodified instruction, if the copy is read in a way that doesn't allow this.
fn forward_copy(insn: &Insn, dst: usize, src: usize, pair: bool) -> Insn {
    let mut new = insn.clone();
    let ops = operands(insn);
    for &idx in source_operands(insn.name()) {
        let Some(reg) = ops.get(idx).and_then(|op| parse_reg(op)) else {
            continue;
        };
        let lane = reg.wrapping_sub(dst);
        if lane >= if pair { 2 } else { 1 } {
            continue;
        }
        let new_reg = src + lane;
        if
        // A single register of the copy can't be read as part of a register pair.
        (insn.name() == "movw" && !pair)
            // The result is undefined, if the source of a store is the pointer register.
            || (matches!(insn.name(), "st" | "std") && new_reg >= 26)
        {
            continue;
        }
        new.set_op(idx, format!("r{new_reg}"));
        new.set_comment(Some(format!(
            "The original source register is a copy of r{src}. Read r{src} directly."
        )));
    }
    new
}

fn is_logic_op_on(insn: &Insn, reg: usize) -> bool {
    matches!(
        insn.name(),
        "and" | "andi" | "or" | "ori" | "eor" | "sbr" | "cbr"
    ) && operands(insn)
        .first()
        .is_some_and(|op| parse_reg(op) == Some(reg))
}

impl PartIr {
    fn new(part: &Part, kind: Kind, ext_labels: HashSet<String>, entry_forced: bool) -> Self {
        let mut nodes = vec![];
        let mut orig = vec![];
        for (origin, insn) in part.insns().iter().enumerate() {
            let insns: Vec<&Insn> = match insn.patch() {
                Some(patch) => patch.insns().iter().collect(),
                None => vec![insn],
            };
            orig.push(insns.iter().map(|insn| insn.to_string()).collect());
            for insn in insns {
                nodes.push(Node {
                    insn: insn.clone(),
                    origin,
                });
            }
        }
        Self {
            name: part.name().to_string(),
            kind,
            nodes,
            orig,
            ext_labels,
            entry_forced,
        }
    }

    fn write_back(self, part: &mut Part) {
        let mut new = vec![vec![]; self.orig.len()];
        for node in self.nodes {
            new[node.origin].push(node.insn);
        }
        for (i, insns) in new.into_iter().enumerate() {
            let text: Vec<String> = insns.iter().map(|insn| insn.to_string()).collect();
            if text != self.orig[i] {
                part.insn_at_mut(i).set_patch(Some(InsnPatch::new(insns)));
            }
        }
    }

    /// Replace an instruction with a comment. The label of the instruction stays.
    fn comment_out(&mut self, i: usize, reason: &str) {
        let node = &mut self.nodes[i];
        node.insn = Insn::comment_out(
            &node.insn,
            reason.to_string()
        );
    }

    fn comment_out_all(&mut self, indices: &[usize], reason: &str) {
        for &i in indices {
            self.comment_out(i, reason);
        }
    }

    fn cfg(&self) -> Cfg {
        let n = self.nodes.len();
        let effs: Vec<Effects> = self.nodes.iter().map(|node| decode(&node.insn)).collect();

        let mut labels = HashMap::new();
        labels.insert(self.name.as_str(), 0);
        for (i, node) in self.nodes.iter().enumerate() {
            if let Some(label) = node.insn.label() {
                labels.insert(label, i);
            }
        }

        let mut pinned = vec![false; n];
        let mut succ = vec![vec![]; n];
        let mut exits = vec![false; n];
        for (i, eff) in effs.iter().enumerate() {
            let mut edge = |target: Option<usize>| match target {
                Some(t) => succ[i].push(t),
                None => exits[i] = true,
            };
            let next = (i + 1 < n).then_some(i + 1);
            match &eff.flow {
                Flow::Next | Flow::Call(_) | Flow::CallIndirect => edge(next),
                Flow::Jump(label) => edge(labels.get(label.as_str()).copied()),
                Flow::Branch(label) => {
                    edge(labels.get(label.as_str()).copied());
                    edge(next);
                }
                Flow::Skip => {
                    edge(next);
                    let shadow = (i + 1..n).find(|&j| !self.nodes[j].insn.name().is_empty());
                    edge(shadow.and_then(|j| (j + 1 < n).then_some(j + 1)));
                    if let Some(j) = shadow {
                        pinned[j] = true;
                    }
                }
                Flow::Return | Flow::JumpIndirect => exits[i] = true,
            }
        }

        let forced = self
            .nodes
            .iter()
            .map(|node| {
                node.insn
                    .label()
                    .is_some_and(|label| self.ext_labels.contains(label))
            })
            .collect();

        let ret_live = match self.kind {
            // The caller doesn't expect anything in the status flags or in the
            // registers that a function may use for scratch (r0, X and Z).
            Kind::Function => Live {
                regs: ALL_REGS & !(reg_bit(0) | pair_bits(26) | pair_bits(30)),
                flags: 0,
            },
            Kind::Isr => Live {
                regs: ALL_REGS,
                flags: ALL_FLAGS,
            },
        };

        Cfg {
            effs,
            pinned,
            succ,
            exits,
            forced,
            ret_live,
        }
    }

    /// The state before each instruction.
    /// None for instructions that are never executed.
    fn forward(&self, cfg: &Cfg, ctx: &Ctx) -> Vec<Option<State>> {
        let n = self.nodes.len();
        let mut ins: Vec<Option<State>> = vec![None; n];
        if n > 0 {
            ins[0] = Some(match self.kind {
                Kind::Function if !self.entry_forced => State::abi_entry(),
                _ => State::unknown(),
            });
        }
        for (i, forced) in cfg.forced.iter().enumerate() {
            if *forced {
                ins[i] = Some(State::unknown());
            }
        }
        let mut work: VecDeque<usize> = (0..n).filter(|&i| ins[i].is_some()).collect();

        while let Some(i) = work.pop_front() {
            let mut state = ins[i].clone().unwrap();
            transfer(&mut state, &self.nodes[i].insn, &cfg.effs[i], ctx);
            for &s in &cfg.succ[i] {
                let merged = match &ins[s] {
                    None => state.clone(),
                    Some(cur) => cur.meet(&state),
                };
                if ins[s].as_ref() != Some(&merged) {
                    ins[s] = Some(merged);
                    work.push_back(s);
                }
            }
        }
        ins
    }

    /// Comment out instructions that write a value into a register that already has this value.
    fn pass_redundant(&mut self, ctx: &Ctx) -> bool {
        let cfg = self.cfg();
        let ins = self.forward(&cfg, ctx);
        let live = cfg.liveness();

        let mut remove = vec![];
        for (i, node) in self.nodes.iter().enumerate() {
            if node.insn.is_commented_out() {
                continue;
            }
            let Some(state) = &ins[i] else {
                continue;
            };
            let eff = &cfg.effs[i];
            if is_removable(&node.insn, eff)
                && !cfg.pinned[i]
                && eff.flags_def & live[i].flags == 0
                && is_noop(&node.insn, state)
            {
                remove.push(i);
            }
        }
        self.comment_out_all(
            &remove,
            "The destination already contains the computed value and the affected flags are not live",
        );
        !remove.is_empty()
    }

    /// Read from the zero register instead of from a register that is known to be zero.
    /// This is not a reduction by itself, but the other register might become unused.
    fn pass_zero_src(&mut self, ctx: &Ctx) -> bool {
        let cfg = self.cfg();
        let ins = self.forward(&cfg, ctx);

        let mut changed = false;
        for (i, node) in self.nodes.iter_mut().enumerate() {
            if node.insn.is_commented_out() {
                continue;
            }
            let Some(state) = &ins[i] else {
                continue;
            };
            if cfg.pinned[i] || state.value[ZERO_REG] != Some(0) {
                continue;
            }
            for &idx in source_operands(node.insn.name()) {
                // r1 can't be the source of a `movw`.
                if node.insn.name() == "movw" {
                    break;
                }
                let replace = {
                    let ops = operands(&node.insn);
                    ops.get(idx)
                        .and_then(|op| parse_reg(op))
                        .is_some_and(|src| {
                            let used_elsewhere = ops
                                .iter()
                                .enumerate()
                                .any(|(k, op)| k != idx && parse_reg(op) == Some(src));
                            src != ZERO_REG && state.value[src] == Some(0) && !used_elsewhere
                        })
                };
                if replace {
                    node.insn.set_op(idx, format!("r{ZERO_REG}"));
                    node.insn
                        .set_comment(Some("The original source register is known to be zero. Use zero-reg instead.".to_string()));
                    changed = true;
                }
            }
        }
        changed
    }

    /// Comment out instructions whose register and flag results are never read.
    fn pass_dead(&mut self) -> bool {
        let cfg = self.cfg();
        let live = cfg.liveness();

        let mut remove = vec![];
        for (i, eff) in cfg.effs.iter().enumerate() {
            if !self.nodes[i].insn.is_commented_out()
                && is_removable(&self.nodes[i].insn, eff)
                && !cfg.pinned[i]
                && eff.defs & live[i].regs == 0
                && eff.flags_def & live[i].flags == 0
            {
                remove.push(i);
            }
        }
        self.comment_out_all(&remove, "Its register and flag results are never used");
        !remove.is_empty()
    }

    /// Comment out `cpi rX, 0` after a logical operation on rX.
    /// The logical operation already sets the flags (except for C and H) the same way.
    fn pass_cmp_zero(&mut self) -> bool {
        let cfg = self.cfg();
        let live = cfg.liveness();

        let mut remove = vec![];
        for (i, node) in self.nodes.iter().enumerate() {
            if node.insn.is_commented_out()
                || node.insn.name() != "cpi"
                || node.insn.label().is_some()
                || cfg.pinned[i]
            {
                continue;
            }
            let ops = operands(&node.insn);
            let (Some(reg), Some(0)) = (
                ops.first().and_then(|op| parse_reg(op)),
                ops.get(1).and_then(|op| parse_imm(op)),
            ) else {
                continue;
            };
            if live[i].flags & (FLAG_C | FLAG_H) == 0 && self.follows_logic_op(i, reg, &cfg) {
                remove.push(i);
            }
        }
        self.comment_out_all(
            &remove,
            "The preceding logical operation already sets the flags needed here",
        );
        !remove.is_empty()
    }

    /// The instruction `i` is only reached through a logical operation on `reg`
    /// without any change of `reg` or the flags in between.
    fn follows_logic_op(&self, i: usize, reg: usize, cfg: &Cfg) -> bool {
        let mut j = i;
        while j > 0 {
            if self.nodes[j].insn.label().is_some() {
                return false;
            }
            j -= 1;
            if self.nodes[j].insn.is_commented_out() {
                continue;
            }
            if is_logic_op_on(&self.nodes[j].insn, reg) {
                return true;
            }
            let eff = &cfg.effs[j];
            if eff.unknown
                || eff.flow != Flow::Next
                || eff.flags_def != 0
                || eff.defs & reg_bit(reg) != 0
            {
                return false;
            }
        }
        false
    }

    /// Replace two immediate loads into a register pair
    /// by a `movw`, if another register pair has the values already.
    fn pass_ldi_pair(&mut self, ctx: &Ctx) -> bool {
        let cfg = self.cfg();
        let ins = self.forward(&cfg, ctx);

        let mut changed = false;
        let mut i = 0;
        while i + 1 < self.nodes.len() {
            if self.nodes[i].insn.is_commented_out()
                || self.nodes[i + 1].insn.is_commented_out()
            {
                i += 1;
                continue;
            }
            if let Some(state) = &ins[i]
                && !cfg.pinned[i]
                && !cfg.pinned[i + 1]
                && let Some(movw) = self.ldi_pair_to_movw(i, state)
            {
                self.nodes[i].insn = movw;
                self.comment_out(
                    i + 1,
                    "Replaced by the preceding `movw` instruction",
                );
                changed = true;
                i += 2;
            } else {
                i += 1;
            }
        }
        changed
    }

    fn ldi_pair_to_movw(&self, i: usize, state: &State) -> Option<Insn> {
        let (first, second) = (&self.nodes[i].insn, &self.nodes[i + 1].insn);
        if first.name() != "ldi" || second.name() != "ldi" || second.label().is_some() {
            return None;
        }
        let (ops1, ops2) = (operands(first), operands(second));
        let (r1, k1) = (parse_reg(ops1.first()?)?, parse_imm(ops1.get(1)?)?);
        let (r2, k2) = (parse_reg(ops2.first()?)?, parse_imm(ops2.get(1)?)?);
        let (lo, lo_val, hi_val) = match (r1, r2) {
            (r1, r2) if r1 % 2 == 0 && r2 == r1 + 1 => (r1, k1, k2),
            (r1, r2) if r2 % 2 == 0 && r1 == r2 + 1 => (r2, k2, k1),
            _ => return None,
        };
        let src = (0..NUM_REGS).step_by(2).find(|&s| {
            s != lo && state.value[s] == Some(lo_val) && state.value[s + 1] == Some(hi_val)
        })?;
        let mut movw = Insn::new(
            "movw",
            vec![format!("r{lo}"), format!("r{src}")],
            first.label().map(str::to_string),
            first.addr(),
        );
        movw.set_comment(Some(format!(
            "r{src} already contains the values of both immediate loads"
        )));
        Some(movw)
    }

    /// Read the source of a register copy instead of the copy itself,
    /// if the copy becomes unused by that.
    fn pass_copy_forward(&mut self) -> bool {
        let cfg = self.cfg();
        let live = cfg.liveness();

        let mut touched = vec![false; self.nodes.len()];
        let mut edits = vec![];
        for j in 0..self.nodes.len() {
            if self.nodes[j].insn.is_commented_out() || touched[j] || cfg.pinned[j] {
                continue;
            }
            let Some(window) = self.copy_forward_window(j, &cfg, &live, &touched) else {
                continue;
            };
            touched[j] = true;
            for (k, insn) in window {
                touched[k] = true;
                edits.push((k, insn));
            }
        }
        for (k, insn) in &edits {
            self.nodes[*k].insn = insn.clone();
        }
        !edits.is_empty()
    }

    /// The instructions after the copy `j` that can read the source of the copy
    /// instead of the copy, such that the copy is not used anymore.
    fn copy_forward_window(
        &self,
        j: usize,
        cfg: &Cfg,
        live: &[Live],
        touched: &[bool],
    ) -> Option<Vec<(usize, Insn)>> {
        let copy = &self.nodes[j].insn;
        let pair = match copy.name() {
            "mov" => false,
            "movw" => true,
            _ => return None,
        };
        let ops = operands(copy);
        let (dst, src) = (parse_reg(ops.first()?)?, parse_reg(ops.get(1)?)?);
        if dst == src {
            return None;
        }
        let (dst_bits, src_bits) = if pair {
            (pair_bits(dst), pair_bits(src))
        } else {
            (reg_bit(dst), reg_bit(src))
        };

        let mut edits = vec![];
        let mut last = j;
        for k in j + 1..self.nodes.len() {
            let insn = &self.nodes[k].insn;
            let eff = &cfg.effs[k];
            // Control flow can arrive here from somewhere else.
            if insn.label().is_some() {
                break;
            }
            if insn.is_commented_out() {
                last = k;
                continue;
            }
            if touched[k] || eff.unknown {
                return None;
            }
            let new_insn = forward_copy(insn, dst, src, pair);
            if decode(&new_insn).uses & dst_bits != 0 {
                return None;
            }
            if new_insn.to_string() != insn.to_string() {
                edits.push((k, new_insn));
            }
            last = k;
            if eff.flow != Flow::Next || eff.defs & (dst_bits | src_bits) != 0 {
                break;
            }
        }
        // The copy must not be needed behind the window.
        let redefined = if last > j { cfg.effs[last].kills() } else { 0 };
        if edits.is_empty() || live[last].regs & dst_bits & !redefined != 0 {
            return None;
        }
        Some(edits)
    }

    /// Comment out saves of registers that the ISR never modifies.
    fn pass_unused_saves(&mut self, ctx: &Ctx) -> bool {
        let cfg = self.cfg();
        let n = self.nodes.len();

        // The leading pushes of the isr.
        let mut pushes = vec![];
        let mut prologue = 0;
        for (i, node) in self.nodes.iter().enumerate() {
            if i > 0 && node.insn.label().is_some() {
                break;
            }
            if node.insn.is_commented_out() {
                prologue = i + 1;
                continue;
            }
            let ops = operands(&node.insn);
            match (node.insn.name(), &ops[..]) {
                ("push", [reg]) => pushes.push((i, parse_reg(reg))),
                ("in", ["r0", "0x3f"]) | ("eor", ["r1", "r1"]) => (),
                _ => break,
            }
            prologue = i + 1;
        }
        let Some(pushes) = pushes
            .into_iter()
            .map(|(i, reg)| reg.map(|reg| (i, reg)))
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        let pushed: Vec<usize> = pushes.iter().map(|(_, reg)| *reg).collect();
        if pushed.is_empty() || cfg.succ.iter().any(|s| s.contains(&0)) {
            return false;
        }

        // The restores before each return.
        let mut pops = vec![];
        for (i, eff) in cfg.effs.iter().enumerate() {
            if cfg.exits[i] && eff.flow != Flow::Return {
                return false;
            }
            if eff.flow != Flow::Return {
                continue;
            }
            let mut start = i;
            let mut popped = vec![];
            while start > prologue {
                let insn = &self.nodes[start - 1].insn;
                if insn.is_commented_out() {
                    start -= 1;
                    continue;
                }
                let ops = operands(insn);
                match (insn.name(), &ops[..]) {
                    ("pop", [reg]) => popped.push((start - 1, parse_reg(reg))),
                    ("out", ["0x3f", _]) => (),
                    _ => break,
                }
                start -= 1;
            }
            // Nothing but the start of the restore sequence may be jumped to.
            if (start + 1..=i).any(|j| self.nodes[j].insn.label().is_some()) {
                return false;
            }
            popped.reverse();
            let Some(popped) = popped
                .into_iter()
                .map(|(i, reg)| reg.map(|reg| (i, reg)))
                .collect::<Option<Vec<_>>>()
            else {
                return false;
            };
            if !popped
                .iter()
                .map(|(_, reg)| *reg)
                .eq(pushed.iter().rev().copied())
            {
                return false;
            }
            pops.extend(popped);
        }
        if pops.is_empty() {
            return false;
        }

        // The registers that the isr or its callees modify.
        let mut is_save = vec![false; n];
        for (i, _) in pushes.iter().chain(&pops) {
            is_save[*i] = true;
        }
        let mut modified: RegSet = 0;
        for (i, eff) in cfg.effs.iter().enumerate() {
            if is_save[i] {
                continue;
            }
            modified |= eff.defs;
            match &eff.flow {
                Flow::Call(target) => {
                    modified |= ctx.clobbers.get(target).copied().unwrap_or(CALL_CLOBBERED);
                }
                Flow::CallIndirect => modified |= CALL_CLOBBERED,
                _ => (),
            }
        }

        let remove: Vec<usize> = pushes
            .iter()
            .chain(&pops)
            .filter(|(_, reg)| modified & reg_bit(*reg) == 0)
            .map(|(i, _)| *i)
            .collect();
        self.comment_out_all(
            &remove,
            "The ISR and its callees do not modify this register",
        );
        !remove.is_empty()
    }

    fn optimize(&mut self, ctx: &Ctx) -> bool {
        let mut changed = self.pass_redundant(ctx);
        changed |= self.pass_zero_src(ctx);
        changed |= self.pass_dead();
        changed |= self.pass_cmp_zero();
        changed |= self.pass_ldi_pair(ctx);
        changed |= self.pass_copy_forward();
        changed
    }
}

pub async fn run(program: &mut Program) -> ah::Result<bool> {
    let Some(text) = program.section_text_mut() else {
        return Err(err!("Text section not found."));
    };

    let ext = external_refs(text);
    let fall_in = fall_ins(text);
    let ctx = Ctx {
        clobbers: clobbers(text),
    };
    let mut changed = false;
    for (p, part) in text.parts_mut().iter_mut().enumerate() {
        let Some(kind) = part_kind(part) else {
            continue;
        };
        let mut ir = PartIr::new(part, kind, ext[p].clone(), fall_in[p]);
        if ir.optimize(&ctx) {
            ir.write_back(part);
            changed = true;
        }
    }

    // The functions are smaller now.
    // Which might make the ISR callees modify fewer registers.
    let ctx = Ctx {
        clobbers: clobbers(text),
    };
    for (p, part) in text.parts_mut().iter_mut().enumerate() {
        if part_kind(part) != Some(Kind::Isr) {
            continue;
        }
        let mut ir = PartIr::new(part, Kind::Isr, ext[p].clone(), fall_in[p]);
        if ir.pass_unused_saves(&ctx) {
            ir.write_back(part);
            changed = true;
        }
    }

    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insn(line: &str, addr: u16) -> Insn {
        let (label, line) = match line.split_once(": ") {
            Some((label, rest)) if !label.contains(' ') => (Some(label.to_string()), rest),
            _ => (None, line),
        };
        let (name, ops) = line.split_once(' ').unwrap_or((line, ""));
        let ops = ops.split(',').map(|op| op.trim().to_string()).collect();
        Insn::new(name, ops, label, addr)
    }

    /// A part starts with a line "name:". The other lines are instructions.
    fn program(text: &str) -> Program {
        let mut section = CodeSection::new(".text");
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            if let Some(name) = line.strip_suffix(':') {
                section.add_part(Part::new(name, name));
            } else {
                let part = section.cur_part_mut().unwrap();
                let addr = part.insns().len() as u16 * 2;
                part.add_insn(insn(line, addr));
            }
        }
        let mut program = Program::new();
        program.set_section_text(Some(section));
        program
    }

    fn lines(text: &str) -> Vec<String> {
        text.lines()
            .map(|line| line.split(';').next().unwrap_or("").trim())
            .filter(|line| !line.is_empty())
            .map(String::from)
            .collect()
    }

    async fn optimized(text: &str) -> Vec<String> {
        let mut program = program(text);
        run(&mut program).await.unwrap();
        lines(&program.to_string())[2..].to_vec()
    }

    async fn check(input: &str, expected: &str) {
        assert_eq!(optimized(input).await, lines(expected));
    }

    async fn check_unchanged(input: &str) {
        check(input, input).await;
    }

    #[tokio::test]
    async fn removed_instructions_are_commented() {
        let input = "f:
            ldi r24, 0x01
            ldi r24, 0x01
            ret";
        let mut program = program(input);
        run(&mut program).await.unwrap();
        let output = program.to_string();
        assert!(output.contains(
            "; ldi r24, 0x01 ; The destination already contains the computed value and the affected flags are not live"
        ));
    }

    #[tokio::test]
    async fn reports_changes_across_rounds() {
        let mut program = program(
            "f:
            mov r26, r24
            sts 0x0100, r26
            ret",
        );
        assert!(run(&mut program).await.unwrap());
        assert!(run(&mut program).await.unwrap());
        assert!(!run(&mut program).await.unwrap());
        assert_eq!(
            lines(&program.to_string())[2..],
            lines("f:\n sts 0x0100, r24\n ret")
        );
    }

    #[tokio::test]
    async fn reports_isr_save_removal() {
        let mut program = program(
            "__vector_1:
            push r20
            pop r20
            reti",
        );
        assert!(run(&mut program).await.unwrap());
        assert!(!run(&mut program).await.unwrap());
    }

    #[tokio::test]
    async fn retries_update_callee_clobbers() {
        let mut program = program(
            "__vector_1:
            push r26
            call f
            pop r26
            reti
            f:
            mov r26, r24
            sts 0x0100, r26
            ret",
        );
        assert!(run(&mut program).await.unwrap());
        assert!(run(&mut program).await.unwrap());
        assert!(!run(&mut program).await.unwrap());
        assert_eq!(
            lines(&program.to_string())[2..],
            lines(
                "__vector_1:
                call f
                reti
                f:
                sts 0x0100, r24
                ret"
            )
        );
    }

    #[tokio::test]
    async fn redundant_loads() {
        check(
            "f:
            ldi r24, 0x78
            sts 0x0107, r24
            ldi r24, 0x78
            sts 0x0108, r24
            ret",
            "f:
            ldi r24, 0x78
            sts 0x0107, r24
            sts 0x0108, r24
            ret",
        ).await;
    }

    #[tokio::test]
    async fn redundant_moves() {
        check(
            "f:
            mov r24, r25
            sts 0x0100, r24
            movw r22, r24
            movw r22, r24
            mov r25, r25
            sts 0x0101, r22
            ret",
            "f:
            mov r24, r25
            sts 0x0100, r24
            movw r22, r24
            sts 0x0101, r22
            ret",
        ).await;
    }

    #[tokio::test]
    async fn loop_invariant() {
        check(
            "f:
            ldi r16, 0x07
            L: sts 0x0100, r16
            ldi r16, 0x07
            rjmp L",
            "f:
            ldi r16, 0x07
            L: sts 0x0100, r16
            rjmp L",
        ).await;
        check_unchanged(
            "f:
            ldi r16, 0x07
            L: sts 0x0100, r16
            ldi r16, 0x08
            rjmp L",
        ).await;
    }

    #[tokio::test]
    async fn join_keeps_label() {
        check(
            "f:
            cpi r16, 0x00
            breq L1
            ldi r24, 0x05
            rjmp L2
            L1: ldi r24, 0x05
            L2: ldi r24, 0x05
            sts 0x0100, r24
            ret",
            "f:
            cpi r16, 0x00
            breq L1
            ldi r24, 0x05
            rjmp L2
            L1: ldi r24, 0x05
            L2:
            sts 0x0100, r24
            ret",
        ).await;
    }

    #[tokio::test]
    async fn join_of_different_values() {
        check_unchanged(
            "f:
            cpi r16, 0x00
            breq L1
            ldi r24, 0x05
            rjmp L2
            L1: ldi r24, 0x06
            L2: sts 0x0100, r24
            ldi r24, 0x05
            sts 0x0101, r24
            ret",
        ).await;
    }

    #[tokio::test]
    async fn label_used_by_other_part() {
        check_unchanged(
            "f:
            ldi r24, 0x05
            sts 0x0101, r24
            L: ldi r24, 0x05
            sts 0x0100, r24
            ret
            g:
            rjmp L",
        ).await;
    }

    #[tokio::test]
    async fn calls() {
        // r16 is preserved by the callee. r24 is not.
        check(
            "f:
            ldi r16, 0x05
            ldi r24, 0x05
            rcall g
            ldi r16, 0x05
            ldi r24, 0x05
            sts 0x0100, r24
            sts 0x0101, r16
            ret
            g:
            ret",
            "f:
            ldi r16, 0x05
            ldi r24, 0x05
            rcall g
            ldi r24, 0x05
            sts 0x0100, r24
            sts 0x0101, r16
            ret
            g:
            ret",
        ).await;
        // The callee modifies r16.
        check_unchanged(
            "f:
            ldi r16, 0x05
            rcall g
            ldi r16, 0x05
            sts 0x0101, r16
            ret
            g:
            inc r16
            ret",
        ).await;
    }

    #[tokio::test]
    async fn zero_register() {
        check(
            "f:
            ldi r24, 0x00
            sts 0x0100, r24
            ldi r24, 0x01
            sts 0x0101, r24
            ret",
            "f:
            sts 0x0100, r1
            ldi r24, 0x01
            sts 0x0101, r24
            ret",
        ).await;
        // r1 is not zero after a multiplication.
        check_unchanged(
            "f:
            mul r24, r25
            ldi r18, 0x00
            sts 0x0100, r18
            ret",
        ).await;
        check(
            "f:
            mul r24, r25
            eor r1, r1
            ldi r18, 0x00
            sts 0x0100, r18
            ret",
            "f:
            mul r24, r25
            eor r1, r1
            ldi r18, 0x00
            sts 0x0100, r1
            ret",
        ).await;
        // ISRs don't start with a zero register.
        check_unchanged(
            "__vector_1:
            ldi r18, 0x00
            sts 0x0100, r18
            reti",
        ).await;
    }

    #[tokio::test]
    async fn constant_folding() {
        check(
            "f:
            ldi r18, 0x00
            or r24, r18
            ori r25, 0x00
            and r26, r26
            sts 0x0100, r24
            sts 0x0101, r25
            sts 0x0102, r26
            ret",
            "f:
            ldi r18, 0x00
            sts 0x0100, r24
            sts 0x0101, r25
            sts 0x0102, r26
            ret",
        ).await;
        // The flags are needed.
        check_unchanged(
            "f:
            ori r25, 0x00
            breq L
            sts 0x0100, r25
            L: ret",
        ).await;
    }

    #[tokio::test]
    async fn dead_writes() {
        check(
            "f:
            ldi r24, 0x01
            inc r24
            ldi r24, 0x05
            sts 0x0100, r24
            ret",
            "f:
            ldi r24, 0x01
            ldi r24, 0x05
            sts 0x0100, r24
            ret",
        ).await;
        // The result of the increment is not used, but the flags are.
        check_unchanged(
            "f:
            inc r24
            ldi r24, 0x05
            brne L
            sts 0x0100, r24
            L: ret",
        ).await;
        // The register is used by the caller.
        check_unchanged(
            "f:
            ldi r24, 0x05
            ret",
        ).await;
    }

    #[tokio::test]
    async fn dead_writes_at_return() {
        // The caller doesn't expect anything in r30 and in the flags.
        check(
            "f:
            ldi r30, 0x05
            ldi r18, 0x05
            subi r18, 0x01
            ret",
            "f:
            ldi r18, 0x05
            subi r18, 0x01
            ret",
        ).await;
    }

    #[tokio::test]
    async fn io_reads_are_kept() {
        check_unchanged(
            "f:
            in r24, 0x06
            ldi r24, 0x05
            lds r25, 0x0100
            ldi r25, 0x05
            ret",
        ).await;
    }

    #[tokio::test]
    async fn skip_shadow_is_kept() {
        check_unchanged(
            "f:
            ldi r24, 0x01
            sbrc r25, 0
            ldi r24, 0x01
            sts 0x0100, r24
            ret",
        ).await;
    }

    #[tokio::test]
    async fn cmp_zero_after_logic_op() {
        check(
            "f:
            lds r24, 0x0100
            andi r24, 0x01
            cpi r24, 0x00
            brne L
            sts 0x0101, r24
            L: ret",
            "f:
            lds r24, 0x0100
            andi r24, 0x01
            brne L
            sts 0x0101, r24
            L: ret",
        ).await;
        // The logic operation is not directly before the compare.
        check(
            "f:
            lds r24, 0x0100
            andi r24, 0x01
            mov r25, r24
            sts 0x0102, r25
            cpi r24, 0x00
            brne L
            L: ret",
            "f:
            lds r24, 0x0100
            andi r24, 0x01
            mov r25, r24
            sts 0x0102, r25
            brne L
            L: ret",
        ).await;
        // The carry flag is used.
        check_unchanged(
            "f:
            lds r24, 0x0100
            andi r24, 0x01
            cpi r24, 0x00
            brcs L
            L: ret",
        ).await;
        // The compare is reached from somewhere else.
        check_unchanged(
            "f:
            lds r24, 0x0100
            andi r24, 0x01
            L: cpi r24, 0x00
            brne L
            ret",
        ).await;
        // The register changed.
        check_unchanged(
            "f:
            lds r24, 0x0100
            andi r24, 0x01
            sts 0x0101, r24
            lds r24, 0x0102
            cpi r24, 0x00
            brne L
            L: ret",
        ).await;
    }

    #[tokio::test]
    async fn immediate_pair_to_movw() {
        check(
            "f:
            ldi r16, 0x12
            ldi r17, 0x34
            rcall g
            ldi r25, 0x34
            ldi r24, 0x12
            sts 0x0100, r24
            sts 0x0101, r25
            ret
            g:
            ret",
            "f:
            ldi r16, 0x12
            ldi r17, 0x34
            rcall g
            movw r24, r16
            sts 0x0100, r24
            sts 0x0101, r25
            ret
            g:
            ret",
        ).await;
        // Not a register pair.
        check_unchanged(
            "f:
            ldi r16, 0x12
            ldi r17, 0x34
            rcall g
            ldi r23, 0x34
            ldi r24, 0x12
            sts 0x0100, r24
            sts 0x0101, r23
            ret
            g:
            ret",
        ).await;
    }

    #[tokio::test]
    async fn runtime_parts_are_not_touched() {
        check_unchanged(
            "__do_something:
            ldi r24, 0x05
            ldi r24, 0x05
            ret",
        ).await;
    }

    #[tokio::test]
    async fn unused_isr_saves() {
        check(
            "__vector_1:
            push r0
            in r0, 0x3f
            push r0
            push r1
            eor r1, r1
            push r18
            push r24
            push r25
            push r30
            lds r24, 0x0100
            inc r24
            sts 0x0100, r24
            sts 0x0101, r1
            L: pop r30
            pop r25
            pop r24
            pop r18
            pop r1
            pop r0
            out 0x3f, r0
            pop r0
            reti",
            "__vector_1:
            push r0
            in r0, 0x3f
            push r0
            push r1
            eor r1, r1
            push r24
            lds r24, 0x0100
            inc r24
            sts 0x0100, r24
            sts 0x0101, r1
            L:
            pop r24
            pop r1
            pop r0
            out 0x3f, r0
            pop r0
            reti",
        ).await;
    }

    #[tokio::test]
    async fn unused_zero_register_save() {
        // The isr doesn't use the zero register. Neither do its callees.
        check(
            "__vector_1:
            push r0
            in r0, 0x3f
            push r0
            push r1
            eor r1, r1
            push r24
            lds r24, 0x0100
            inc r24
            sts 0x0100, r24
            pop r24
            pop r1
            pop r0
            out 0x3f, r0
            pop r0
            reti",
            "__vector_1:
            push r0
            in r0, 0x3f
            push r0
            push r24
            lds r24, 0x0100
            inc r24
            sts 0x0100, r24
            pop r24
            pop r0
            out 0x3f, r0
            pop r0
            reti",
        ).await;
    }

    #[tokio::test]
    async fn isr_saves_for_callees() {
        // g modifies r18 and r19.
        check(
            "__vector_1:
            push r0
            in r0, 0x3f
            push r0
            push r1
            eor r1, r1
            push r18
            push r19
            push r20
            rcall g
            pop r20
            pop r19
            pop r18
            pop r1
            pop r0
            out 0x3f, r0
            pop r0
            reti
            g:
            ldi r18, 0x01
            mov r19, r18
            ret",
            "__vector_1:
            push r0
            in r0, 0x3f
            push r0
            push r1
            eor r1, r1
            push r18
            push r19
            rcall g
            pop r19
            pop r18
            pop r1
            pop r0
            out 0x3f, r0
            pop r0
            reti
            g:
            ldi r18, 0x01
            mov r19, r18
            ret",
        ).await;
        // Calling an unknown function can modify any scratch register.
        check_unchanged(
            "__vector_1:
            push r0
            in r0, 0x3f
            push r0
            push r1
            eor r1, r1
            push r20
            icall
            pop r20
            pop r1
            pop r0
            out 0x3f, r0
            pop r0
            reti",
        ).await;
    }

    #[tokio::test]
    async fn isr_with_unbalanced_saves() {
        check_unchanged(
            "__vector_1:
            push r0
            in r0, 0x3f
            push r0
            push r1
            eor r1, r1
            push r20
            lds r24, 0x0100
            sts 0x0100, r24
            sts 0x0101, r1
            pop r1
            pop r0
            out 0x3f, r0
            pop r0
            reti",
        ).await;
    }

    #[tokio::test]
    async fn copy_forwarding() {
        // The copy in X is not used anymore.
        check(
            "f:
            movw r26, r24
            sts 0x0100, r26
            sts 0x0101, r27
            ret",
            "f:
            movw r26, r24
            sts 0x0100, r24
            sts 0x0101, r25
            ret",
        ).await;
        check(
            "f:
            movw r26, r24
            movw r30, r26
            ld r18, Z
            ret",
            "f:
            movw r26, r24
            movw r30, r24
            ld r18, Z
            ret",
        ).await;
        // X is used as pointer.
        check_unchanged(
            "f:
            movw r26, r24
            ld r18, X
            sts 0x0100, r26
            ret",
        ).await;
        // X is used behind a label.
        check_unchanged(
            "f:
            mov r26, r24
            sts 0x0100, r26
            L: sts 0x0101, r26
            ret",
        ).await;
        // The source is modified, but the copy is still needed.
        check_unchanged(
            "f:
            mov r26, r24
            ldi r24, 0x05
            sts 0x0100, r26
            sts 0x0101, r24
            ret",
        ).await;
        // r26:r27 is only a copy in r26.
        check_unchanged(
            "f:
            mov r26, r24
            movw r30, r26
            ld r18, Z
            ret",
        ).await;
    }

    #[tokio::test]
    async fn existing_patches_are_kept() {
        let mut program = program(
            "f:
            push r2
            ldi r24, 0x05
            ldi r24, 0x05
            sts 0x0100, r24
            ret",
        );
        let text = program.section_text_mut().unwrap();
        text.part_at_mut(0)
            .insn_at_mut(0)
            .set_patch(Some(InsnPatch::empty()));
        run(&mut program).await.unwrap();
        assert_eq!(
            lines(&program.to_string())[2..],
            lines(
                "f:
                ldi r24, 0x05
                sts 0x0100, r24
                ret"
            )
        );
    }
}

// vim: ts=4 sw=4 expandtab
