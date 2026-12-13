// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

use crate::{
    reg_analysis::{Cfg, PartIr, run_pass, Ctx},
    program::Program,
};
use crate::{
    avr_insn::{FLAG_C, FLAG_H, Flow, operands, parse_imm, parse_reg, reg_bit},
    program::Insn,
};
use anyhow as ah;

fn is_logic_op_on(insn: &Insn, reg: usize) -> bool {
    matches!(
        insn.name(),
        "and" | "andi" | "or" | "ori" | "eor" | "sbr" | "cbr"
    ) && operands(insn)
        .first()
        .is_some_and(|op| parse_reg(op) == Some(reg))
}

/// Comment out `cpi rX, 0` after a logical operation on rX.
/// The logical operation already sets the flags (except for C and H) the same way.
fn pass_cmp_zero(ir: &mut PartIr, _ctx: &Ctx) -> bool {
    let cfg = ir.cfg();
    let live = cfg.liveness();

    let mut remove = vec![];
    for (i, node) in ir.nodes.iter().enumerate() {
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
        if live[i].flags & (FLAG_C | FLAG_H) == 0 && follows_logic_op(ir, i, reg, &cfg) {
            remove.push(i);
        }
    }
    ir.comment_out_all(
        &remove,
        "The preceding logical operation already sets the flags needed here",
    );
    !remove.is_empty()
}

/// The instruction `i` is only reached through a logical operation on `reg`
/// without any change of `reg` or the flags in between.
fn follows_logic_op(ir: &PartIr, i: usize, reg: usize, cfg: &Cfg) -> bool {
    let mut j = i;
    while j > 0 {
        if ir.nodes[j].insn.label().is_some() {
            return false;
        }
        j -= 1;
        if ir.nodes[j].insn.is_commented_out() {
            continue;
        }
        if is_logic_op_on(&ir.nodes[j].insn, reg) {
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

pub async fn run(program: &mut Program) -> ah::Result<bool> {
    run_pass(program, false, pass_cmp_zero)
}

// vim: ts=4 sw=4 expandtab
