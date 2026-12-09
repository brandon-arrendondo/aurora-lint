// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 BISSELL Homecare, Inc.

//! SIG02-C: Avoid using signals to implement normal functionality
//!
//! CERT gives no checkable predicate for "normal functionality", so the rule
//! reports the one form its noncompliant example shows: the program sending
//! a signal to itself. That is `raise()`, `pthread_kill()` (a thread of this
//! process), or `kill()` aimed at `getpid()`, each resolved to the library
//! function rather than matched by spelling (ADR-0006), whatever the signal:
//! CERT names no set of signals that carry normal functionality, so the rule
//! does not choose sends by the signal's name. Registering a handler is not a
//! send: `signal(SIGPIPE, SIG_IGN)` installs none, and whether a registered
//! handler carries normal functionality is a design judgment. Unsafe calls
//! inside a handler belong to SIG30-C and SIG31-C.
//!
//! ## Non-compliant example:
//!
//! ```c
//! void notify_self(void) {
//!     raise(SIGUSR1);  /* The program signals itself to do ordinary work */
//! }
//! ```
//!
//! ## Compliant solution:
//!
//! ```c
//! // Use proper synchronization primitives
//! pthread_mutex_t mutex;
//! pthread_cond_t cond;
//!
//! void thread_notify() {
//!     pthread_mutex_lock(&mutex);
//!     pthread_cond_signal(&cond);
//!     pthread_mutex_unlock(&mutex);
//! }
//! ```

use super::super::{CertRule, RuleViolation};
use crate::analyze::context::ProjectContext;
use crate::manifest::Severity;
use crate::utility::cert_c::ast_utils::get_node_text;
use crate::utility::cert_c::thread_api::{self, ProjectFunctions};
use lang_parsing_substrate::query;
use std::cell::RefCell;
use tree_sitter::Node;

#[derive(Default)]
pub struct Sig02C {
    /// The project's function definitions in every scanned file, for a
    /// library name the project defines itself.
    project: RefCell<Option<ProjectFunctions>>,
}

/// `expr` with any enclosing parentheses removed.
fn strip_parens<'a>(expr: Node<'a>) -> Node<'a> {
    let mut expr = expr;
    while expr.kind() == "parenthesized_expression" {
        match expr.named_child(0) {
            Some(inner) => expr = inner,
            None => break,
        }
    }
    expr
}

impl Sig02C {
    pub fn new() -> Self {
        Self::default()
    }

    /// True when `arg` is a call of the library's `getpid()`: the process
    /// a `kill()` aimed at it signals is the caller's own.
    fn is_own_pid(arg: Node, source: &str, project: Option<&ProjectFunctions>) -> bool {
        let arg = strip_parens(arg);
        arg.kind() == "call_expression"
            && arg
                .child_by_field_name("arguments")
                .is_some_and(|a| a.named_child_count() == 0)
            && thread_api::library_call(&arg, source, project) == Some("getpid")
    }

    /// The message and suggestion for `call` when it sends a signal to the
    /// program's own process or thread, else `None`. Whether the send carries
    /// normal functionality is the reviewer's call, so the message names the
    /// send and the recommendation, not an intent the tool cannot know.
    fn own_process_send(
        &self,
        call: &Node,
        source: &str,
        project: Option<&ProjectFunctions>,
    ) -> Option<(&'static str, &'static str)> {
        let callee = call.child_by_field_name("function")?;
        // The name first, since resolving the callee reads the whole file.
        let (name, signal_index, message, suggestion) = match get_node_text(&callee, source) {
            "raise" => ("raise", 0, "raise() sends the program's own process a signal; signals should report abnormal events, not carry normal functionality (SIG02-C). Review whether this one does.", "If this signal carries ordinary work, use a function call and its return value instead. If it reports an abnormal event, such as a failed assertion or a fatal error, it is the use SIG02-C allows."),
            "kill" => ("kill", 1, "kill(getpid(), ...) sends the program's own process a signal; signals should report abnormal events, not carry normal functionality (SIG02-C). Review whether this one does.", "If this signal carries ordinary work, use a function call within the process, or a pipe or message queue between processes, instead. If it reports an abnormal event, such as re-raising a fatal signal, it is the use SIG02-C allows."),
            "pthread_kill" => ("pthread_kill", 1, "pthread_kill() sends a thread of the program's own process a signal; signals should report abnormal events, not carry normal functionality (SIG02-C). Review whether this one does.", "If this signal carries work between threads, use a condition variable or a message queue instead. If it reports an abnormal event, it is the use SIG02-C allows."),
            _ => return None,
        };
        if thread_api::library_call(call, source, project) != Some(name) {
            return None;
        }
        let args = call.child_by_field_name("arguments")?;
        // A send names its signal; a call without one is not a send.
        args.named_child(signal_index)?;
        if name == "kill" && !Self::is_own_pid(args.named_child(0)?, source, project) {
            return None;
        }
        Some((message, suggestion))
    }

    fn check_node(&self, node: &Node, source: &str, violations: &mut Vec<RuleViolation>) {
        let project = self.project.borrow();
        for call in query::find_descendants_of_kind(*node, "call_expression") {
            let Some((message, suggestion)) =
                self.own_process_send(&call, source, project.as_ref())
            else {
                continue;
            };
            violations.push(RuleViolation {
                rule_id: self.rule_id().to_string(),
                // CERT's rating for SIG02-C, the same for each of the three sends.
                severity: self.severity(),
                message: message.to_string(),
                file_path: String::new(),
                line: call.start_position().row + 1,
                column: call.start_position().column + 1,
                suggestion: Some(suggestion.to_string()),
                ..Default::default()
            });
        }
    }
}

impl CertRule for Sig02C {
    fn rule_id(&self) -> &'static str {
        "SIG02-C"
    }

    fn description(&self) -> &'static str {
        "Avoid using signals to implement normal functionality"
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn cert_id(&self) -> &'static str {
        "SIG02-C"
    }

    fn set_project_context(&self, context: &ProjectContext) {
        *self.project.borrow_mut() = Some(ProjectFunctions::of(context));
    }

    fn set_file_path(&self, path: &std::path::Path) {
        if let Some(project) = self.project.borrow_mut().as_mut() {
            project.set_file(path);
        }
    }

    fn scan(&self, node: &Node, source: &str, violations: &mut Vec<RuleViolation>) {
        self.check_node(node, source, violations);
    }
}
