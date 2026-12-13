// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

//! Shared register analysis for patch steps.

use crate::{
    abi::{CALL_CLOBBERED, ZERO_REG},
    avr_insn::{
        ALL_FLAGS, ALL_REGS, Effects, Flow, NUM_REGS, RegSet, decode, operands, pair_bits,
        parse_imm, parse_reg, reg_bit, regs_in,
    },
    program::{CodeSection, Insn, InsnPatch, Part, Program},
};
use anyhow::{self as ah, format_err as err};
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Copy, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    /// A function that follows the calling convention.
    Function,
    /// An interrupt service routine.
    Isr,
}

pub(super) fn part_kind(part: &Part) -> Option<Kind> {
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
pub(super) fn is_removable(insn: &Insn, eff: &Effects) -> bool {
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
pub(super) fn external_refs(text: &CodeSection) -> Vec<HashSet<String>> {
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
pub(super) fn fall_ins(text: &CodeSection) -> Vec<bool> {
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
pub(super) fn clobbers(text: &CodeSection) -> HashMap<String, RegSet> {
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

pub(super) struct Ctx {
    pub(super) clobbers: HashMap<String, RegSet>,
}

/// What is known about the values in the registers at one point of the program.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct State {
    /// Registers with the same class have the same value.
    /// The class is the number of the lowest register in the class.
    class: [u8; NUM_REGS],
    /// The constant value, if known.
    pub(super) value: [Option<u8>; NUM_REGS],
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
pub(super) fn is_noop(insn: &Insn, state: &State) -> bool {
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
pub(super) struct Live {
    pub(super) regs: RegSet,
    pub(super) flags: u8,
}

/// Control flow graph of a function. One node per instruction.
pub(super) struct Cfg {
    pub(super) effs: Vec<Effects>,
    /// The instruction is conditionally skipped by the previous instruction.
    pub(super) pinned: Vec<bool>,
    /// Successors inside of the function.
    pub(super) succ: Vec<Vec<usize>>,
    /// Control flow can leave the function, or the target is unknown.
    pub(super) exits: Vec<bool>,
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
    pub(super) fn liveness(&self) -> Vec<Live> {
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

pub(super) struct Node {
    pub(super) insn: Insn,
    /// Index of the original instruction in the part.
    origin: usize,
}

pub(super) struct PartIr {
    name: String,
    kind: Kind,
    pub(super) nodes: Vec<Node>,
    /// The text of the instructions that each original instruction was before the optimization.
    orig: Vec<Vec<String>>,
    ext_labels: HashSet<String>,
    /// The first instruction can be reached by falling through from the previous part.
    entry_forced: bool,
}

/// The indices of the operands of an instruction that are only read as a register.
/// Any other register can be read there instead.
pub(super) fn source_operands(name: &str) -> &'static [usize] {
    match name {
        "mov" | "movw" | "add" | "adc" | "sub" | "sbc" | "and" | "or" | "eor" | "cp" | "cpc"
        | "sts" | "st" | "std" | "out" => &[1],
        "cpse" | "mul" => &[0, 1],
        "push" | "sbrc" | "sbrs" | "bst" => &[0],
        _ => &[],
    }
}

impl PartIr {
    pub(super) fn new(
        part: &Part,
        kind: Kind,
        ext_labels: HashSet<String>,
        entry_forced: bool,
    ) -> Self {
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

    pub(super) fn write_back(self, part: &mut Part) {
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
    pub(super) fn comment_out(&mut self, i: usize, reason: &str) {
        let node = &mut self.nodes[i];
        node.insn = Insn::comment_out(&node.insn, reason.to_string());
    }

    pub(super) fn comment_out_all(&mut self, indices: &[usize], reason: &str) {
        for &i in indices {
            self.comment_out(i, reason);
        }
    }

    pub(super) fn cfg(&self) -> Cfg {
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
    pub(super) fn forward(&self, cfg: &Cfg, ctx: &Ctx) -> Vec<Option<State>> {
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
}

pub(super) fn run_pass(
    program: &mut Program,
    isr_only: bool,
    pass: fn(&mut PartIr, &Ctx) -> bool,
) -> ah::Result<bool> {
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
        if isr_only && kind != Kind::Isr {
            continue;
        }
        let mut ir = PartIr::new(part, kind, ext[p].clone(), fall_in[p]);
        if pass(&mut ir, &ctx) {
            ir.write_back(part);
            changed = true;
        }
    }
    Ok(changed)
}

// vim: ts=4 sw=4 expandtab
