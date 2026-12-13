// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

use crate::{
    reg_analysis::{Ctx, PartIr, is_noop, is_removable, run_pass},
    program::Program,
};
use anyhow as ah;

impl PartIr {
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
}

pub async fn run(program: &mut Program) -> ah::Result<bool> {
    run_pass(program, false, PartIr::pass_redundant)
}

// vim: ts=4 sw=4 expandtab
