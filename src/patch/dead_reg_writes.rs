// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

use crate::{
    reg_analysis::{PartIr, is_removable, run_pass, Ctx},
    program::Program,
};
use anyhow as ah;

/// Comment out instructions whose register and flag results are never read.
fn pass_dead(ir: &mut PartIr, _ctx: &Ctx) -> bool {
    let cfg = ir.cfg();
    let live = cfg.liveness();

    let mut remove = vec![];
    for (i, eff) in cfg.effs.iter().enumerate() {
        if !ir.nodes[i].insn.is_commented_out()
            && is_removable(&ir.nodes[i].insn, eff)
            && !cfg.pinned[i]
            && eff.defs & live[i].regs == 0
            && eff.flags_def & live[i].flags == 0
        {
            remove.push(i);
        }
    }
    ir.comment_out_all(&remove, "Its register and flag results are never used");
    !remove.is_empty()
}

pub async fn run(program: &mut Program) -> ah::Result<bool> {
    run_pass(program, false, pass_dead)
}

// vim: ts=4 sw=4 expandtab
