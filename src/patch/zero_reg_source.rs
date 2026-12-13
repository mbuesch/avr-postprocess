// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

use crate::{
    program::Program,
    reg_analysis::{Ctx, PartIr, run_pass, source_operands},
    abi::ZERO_REG,
    avr_insn::{operands, parse_reg},
};
use anyhow as ah;

impl PartIr {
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
                    node.insn.set_comment(Some(
                        "The original source register is known to be zero. Use zero-reg instead."
                            .to_string(),
                    ));
                    changed = true;
                }
            }
        }
        changed
    }
}

pub async fn run(program: &mut Program) -> ah::Result<bool> {
    run_pass(program, false, PartIr::pass_zero_src)
}

// vim: ts=4 sw=4 expandtab
