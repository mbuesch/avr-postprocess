// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

use crate::{
    reg_analysis::{Ctx, PartIr, State, run_pass},
    program::Program,
};
use crate::{
    avr_insn::{NUM_REGS, operands, parse_imm, parse_reg},
    program::Insn,
};
use anyhow as ah;

impl PartIr {
    /// Replace two immediate loads into a register pair
    /// by a `movw`, if another register pair has the values already.
    fn pass_ldi_pair(&mut self, ctx: &Ctx) -> bool {
        let cfg = self.cfg();
        let ins = self.forward(&cfg, ctx);

        let mut changed = false;
        let mut i = 0;
        while i + 1 < self.nodes.len() {
            if self.nodes[i].insn.is_commented_out() || self.nodes[i + 1].insn.is_commented_out() {
                i += 1;
                continue;
            }
            if let Some(state) = &ins[i]
                && !cfg.pinned[i]
                && !cfg.pinned[i + 1]
                && let Some(movw) = self.ldi_pair_to_movw(i, state)
            {
                self.nodes[i].insn = movw;
                self.comment_out(i + 1, "Replaced by the preceding `movw` instruction");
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
}

pub async fn run(program: &mut Program) -> ah::Result<bool> {
    run_pass(program, false, PartIr::pass_ldi_pair)
}

// vim: ts=4 sw=4 expandtab
