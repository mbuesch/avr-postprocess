// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

use crate::{
    reg_analysis::{PartIr, is_removable, run_pass},
    program::Program,
};
use anyhow as ah;

impl PartIr {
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
}

pub async fn run(program: &mut Program) -> ah::Result<bool> {
    run_pass(program, false, |ir, _| ir.pass_dead())
}

// vim: ts=4 sw=4 expandtab
