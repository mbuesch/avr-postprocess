// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

use super::{
    copy_forward, dead_reg_writes, ldi_pair, redundant_compare, redundant_values, unused_isr_saves,
    zero_reg_source,
};
use crate::patch::patch_program;
use crate::program::{CodeSection, Insn, InsnPatch, Part, Program};

async fn run(program: &mut Program) -> anyhow::Result<bool> {
    let mut changed = redundant_values::run(program).await?;
    changed |= zero_reg_source::run(program).await?;
    changed |= dead_reg_writes::run(program).await?;
    changed |= redundant_compare::run(program).await?;
    changed |= ldi_pair::run(program).await?;
    changed |= copy_forward::run(program).await?;
    changed |= unused_isr_saves::run(program).await?;
    Ok(changed)
}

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
async fn individual_steps_are_selectable() {
    let cases = [
        (
            "redundant-values",
            "f:\n ldi r24, 0x05\n ldi r24, 0x05\n ret",
            "f:\n ldi r24, 0x05\n ret",
        ),
        (
            "zero-reg-source",
            "f:\n ldi r24, 0x00\n sts 0x0100, r24\n ret",
            "f:\n ldi r24, 0x00\n sts 0x0100, r1\n ret",
        ),
        ("dead-reg-writes", "f:\n ldi r26, 0x05\n ret", "f:\n ret"),
        (
            "redundant-compare",
            "f:\n andi r24, 0x01\n cpi r24, 0x00\n brne L\n L: ret",
            "f:\n andi r24, 0x01\n brne L\n L: ret",
        ),
        (
            "ldi-pair",
            "f:\n ldi r16, 0x12\n ldi r17, 0x34\n ldi r24, 0x12\n ldi r25, 0x34\n ret",
            "f:\n ldi r16, 0x12\n ldi r17, 0x34\n movw r24, r16\n ret",
        ),
        (
            "copy-forward",
            "f:\n mov r26, r24\n sts 0x0100, r26\n ret",
            "f:\n mov r26, r24\n sts 0x0100, r24\n ret",
        ),
        (
            "unused-isr-saves",
            "__vector_1:\n push r20\n pop r20\n reti",
            "__vector_1:\n reti",
        ),
    ];
    for (step, input, expected) in cases {
        let mut program = program(input);
        patch_program(&mut program, &[step.to_string()])
            .await
            .unwrap();
        assert_eq!(lines(&program.to_string())[2..], lines(expected), "{step}");
    }
}

#[tokio::test]
async fn selected_steps_iterate_and_update_isr_callees() {
    let input = "__vector_1:
            push r26
            call f
            pop r26
            reti
            f:
            mov r26, r24
            sts 0x0100, r26
            ret";
    let mut program = program(input);
    let steps = ["unused-isr-saves", "copy-forward", "dead-reg-writes"].map(String::from);
    patch_program(&mut program, &steps).await.unwrap();
    assert_eq!(
        lines(&program.to_string())[2..],
        lines("__vector_1:\n call f\n reti\n f:\n sts 0x0100, r24\n ret")
    );
}

#[tokio::test]
async fn individual_steps_require_text_section() {
    let mut program = Program::new();
    let error = patch_program(&mut program, &["dead-reg-writes".into()])
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("Text section not found."));
}

#[tokio::test]
async fn removed_combined_step_is_rejected() {
    let mut program = program("f:\n ret");
    let error = patch_program(&mut program, &["redundant-reg".into()])
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("Unknown optimization step: redundant-reg"));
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
    check_unchanged(
        "f:
            ldi r16, 0x07
            L: sts 0x0100, r16
            ldi r16, 0x08
            rjmp L",
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
    // r1 is not zero after a multiplication.
    check_unchanged(
        "f:
            mul r24, r25
            ldi r18, 0x00
            sts 0x0100, r18
            ret",
    )
    .await;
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
    )
    .await;
    // ISRs don't start with a zero register.
    check_unchanged(
        "__vector_1:
            ldi r18, 0x00
            sts 0x0100, r18
            reti",
    )
    .await;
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
    )
    .await;
    // The flags are needed.
    check_unchanged(
        "f:
            ori r25, 0x00
            breq L
            sts 0x0100, r25
            L: ret",
    )
    .await;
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
    )
    .await;
    // The result of the increment is not used, but the flags are.
    check_unchanged(
        "f:
            inc r24
            ldi r24, 0x05
            brne L
            sts 0x0100, r24
            L: ret",
    )
    .await;
    // The register is used by the caller.
    check_unchanged(
        "f:
            ldi r24, 0x05
            ret",
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
    // The carry flag is used.
    check_unchanged(
        "f:
            lds r24, 0x0100
            andi r24, 0x01
            cpi r24, 0x00
            brcs L
            L: ret",
    )
    .await;
    // The compare is reached from somewhere else.
    check_unchanged(
        "f:
            lds r24, 0x0100
            andi r24, 0x01
            L: cpi r24, 0x00
            brne L
            ret",
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
}

#[tokio::test]
async fn runtime_parts_are_not_touched() {
    check_unchanged(
        "__do_something:
            ldi r24, 0x05
            ldi r24, 0x05
            ret",
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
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
    )
    .await;
    // X is used as pointer.
    check_unchanged(
        "f:
            movw r26, r24
            ld r18, X
            sts 0x0100, r26
            ret",
    )
    .await;
    // X is used behind a label.
    check_unchanged(
        "f:
            mov r26, r24
            sts 0x0100, r26
            L: sts 0x0101, r26
            ret",
    )
    .await;
    // The source is modified, but the copy is still needed.
    check_unchanged(
        "f:
            mov r26, r24
            ldi r24, 0x05
            sts 0x0100, r26
            sts 0x0101, r24
            ret",
    )
    .await;
    // r26:r27 is only a copy in r26.
    check_unchanged(
        "f:
            mov r26, r24
            movw r30, r26
            ld r18, Z
            ret",
    )
    .await;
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
// vim: ts=4 sw=4 expandtab
