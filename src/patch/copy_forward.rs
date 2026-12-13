// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

use crate::{
    reg_analysis::{Cfg, Live, PartIr, run_pass, source_operands},
    avr_insn::{Flow, decode, operands, pair_bits, parse_reg, reg_bit},
    program::{Insn, Program},
};
use anyhow as ah;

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

impl PartIr {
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
}

pub async fn run(program: &mut Program) -> ah::Result<bool> {
    run_pass(program, false, |ir, _| ir.pass_copy_forward())
}

// vim: ts=4 sw=4 expandtab
