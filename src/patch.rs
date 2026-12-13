// -*- coding: utf-8 -*-
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (C) 2025 Michael Büsch <m@bues.ch>

use crate::program::Program;
use anyhow::{self as ah, Context as _, format_err as err};
use std::collections::BTreeMap;

/// Upper bound of patching rounds
const MAX_ROUNDS: usize = 1000;

macro_rules! define_patchers {
    (
        $(
            {
                module: $module:ident,
                name: $name:literal,
                prio: $prio:literal,
                once: $once:literal,
            }
        ),*
    ) => {
        use std::sync::atomic;
        paste::paste! {
            $(
                mod $module;
            )*

            #[allow(non_camel_case_types)]
            enum Steps {
                $(
                    $module,
                )*
            }

            $(
                #[allow(non_upper_case_globals)]
                const [<PRIO_ $module>]: i32 = $prio;
                #[allow(non_upper_case_globals)]
                const [<ONCE_ $module>]: bool = $once;
                #[allow(non_upper_case_globals)]
                static [<EXECD_ $module>]: atomic::AtomicBool = atomic::AtomicBool::new(false);
            )*

            async fn run_step(program: &mut Program, step: &Steps) -> ah::Result<bool> {
                match step {
                    $(
                        Steps::$module => $module::run(program)
                            .await
                            .context($name),
                    )*
                }
            }

            pub async fn patch_program(program: &mut Program, steps: &[String]) -> ah::Result<()> {
                for _ in 0..MAX_ROUNDS {
                    let mut active_steps = BTreeMap::new();
                    let mut something_changed = false;

                    for step in steps {
                        match &step[..] {
                            $(
                                $name => {
                                    active_steps.insert(
                                        [<PRIO_ $module>],
                                        (Steps::$module, [<ONCE_ $module>], &[<EXECD_ $module>]),
                                    );
                                }
                            )*
                            step => {
                                return Err(err!("Unknown optimization step: {step}"));
                            }
                        }
                    }

                    while let Some((_, (step, once, execd))) = active_steps.pop_first() {
                        if !once || !execd.load(atomic::Ordering::Relaxed) {
                            let step_changed = run_step(program, &step).await?;
                            if !once {
                                something_changed |= step_changed;
                            }
                            execd.store(true, atomic::Ordering::Relaxed);
                        }
                    }

                    if !something_changed {
                        break;
                    }
                }
                Ok(())
            }
        }
    }
}

define_patchers! {
    {
        module: main_prologue,
        name: "main-prologue",
        prio: 0,
        once: true,
    }, {
        module: bad_interrupt_exit,
        name: "bad-interrupt-exit",
        prio: 1,
        once: true,
    }, {
        module: redundant_reg,
        name: "redundant-reg",
        prio: 2,
        once: false,
    }
}

// vim: ts=4 sw=4 expandtab
