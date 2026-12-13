// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

use crate::{
    program::Program,
    reg_analysis::{Ctx, PartIr, run_pass},
    abi::CALL_CLOBBERED,
    avr_insn::{Flow, RegSet, operands, parse_reg, reg_bit},
};
use anyhow as ah;

impl PartIr {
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
}

pub async fn run(program: &mut Program) -> ah::Result<bool> {
    run_pass(program, true, PartIr::pass_unused_saves)
}

// vim: ts=4 sw=4 expandtab
