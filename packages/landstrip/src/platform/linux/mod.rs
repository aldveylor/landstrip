// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (c) 2026 Jarkko Sakkinen

pub(crate) mod container;
pub(crate) mod kvm;
mod namespace;
mod signals;

use crate::policy::AccessPolicy;
use crate::trap_fd::TrapFd;
use anyhow::Result;
use clap::ValueEnum;
use clap::builder::PossibleValue;
use serde::Serialize;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::os::fd::RawFd;
use std::path::Path;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum Backend {
    #[default]
    Auto,
    Container,
    Landlock,
    Machine,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ResolvedBackend {
    Container,
    Landlock,
    Machine,
}

impl ResolvedBackend {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Container => "container",
            Self::Landlock => "landlock",
            Self::Machine => "machine",
        }
    }

    fn check_host(self) -> crate::error::Result<()> {
        use crate::error::{Error, Mechanism};

        match self {
            Self::Container => {
                return container::Sandbox::check_host(container::Isolation::Namespaces);
            }
            Self::Landlock => return container::Sandbox::check_host(container::Isolation::Shared),
            Self::Machine => kvm::Sandbox::probe().map_err(|error| {
                Error::sandbox_setup(Mechanism::Kvm, error.into_boxed_dyn_error())
            })?,
        }
        namespace::probe().map_err(|error| {
            Error::sandbox_setup(Mechanism::Namespace, error.into_boxed_dyn_error())
        })
    }
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.to_possible_value()
            .as_ref()
            .map_or("", PossibleValue::get_name)
            .fmt(f)
    }
}

impl Backend {
    fn explicit(self) -> Option<ResolvedBackend> {
        match self {
            Self::Auto => None,
            Self::Container => Some(ResolvedBackend::Container),
            Self::Landlock => Some(ResolvedBackend::Landlock),
            Self::Machine => Some(ResolvedBackend::Machine),
        }
    }

    fn select(
        self,
        mut check: impl FnMut(ResolvedBackend) -> crate::error::Result<()>,
    ) -> (ResolvedBackend, crate::error::Result<()>) {
        if let Some(backend) = self.explicit() {
            return (backend, check(backend));
        }
        match check(ResolvedBackend::Container) {
            Ok(()) => (ResolvedBackend::Container, Ok(())),
            Err(error) => {
                log::debug!("container unavailable, checking landlock: {error}");
                (ResolvedBackend::Landlock, check(ResolvedBackend::Landlock))
            }
        }
    }

    pub(crate) fn resolve(self) -> (ResolvedBackend, crate::error::Result<()>) {
        self.select(ResolvedBackend::check_host)
    }

    pub(crate) fn doctor(self) -> (ResolvedBackend, Result<()>) {
        let (backend, result) = self.resolve();
        (backend, result.map_err(Into::into))
    }

    pub(crate) fn check_host(self) -> crate::error::Result<()> {
        self.resolve().1
    }

    pub(crate) fn execute(
        self,
        policy: &AccessPolicy,
        cwd: &Path,
        tool: &OsStr,
        args: &[OsString],
        trap_fd: Option<&mut TrapFd>,
        inherited_fds: &[RawFd],
    ) -> Result<i32> {
        let backend = if let Some(backend) = self.explicit() {
            backend
        } else {
            let (backend, result) = self.resolve();
            result?;
            backend
        };
        match backend {
            backend @ (ResolvedBackend::Container | ResolvedBackend::Landlock) => {
                let isolation = if backend == ResolvedBackend::Container {
                    container::Isolation::Namespaces
                } else {
                    container::Isolation::Shared
                };
                container::Sandbox::execute(
                    isolation,
                    policy,
                    cwd,
                    tool,
                    args,
                    trap_fd.as_deref(),
                    inherited_fds,
                )
            }
            ResolvedBackend::Machine => {
                kvm::Sandbox::execute(policy, cwd, tool, args, trap_fd, inherited_fds)
            }
        }
    }
}

pub(crate) fn resume_if_requested() -> Option<Result<i32>> {
    kvm::Sandbox::resume_if_requested()
}

#[cfg(test)]
mod tests {
    use super::{Backend, ResolvedBackend};
    use crate::error::{Error, Mechanism};

    #[test]
    fn auto_candidates_and_explicit_machine() {
        use ResolvedBackend::{Container, Landlock, Machine};

        for (requested, unavailable, expected, selected, usable) in [
            (Backend::Auto, &[][..], &[Container][..], Container, true),
            (
                Backend::Auto,
                &[Container][..],
                &[Container, Landlock][..],
                Landlock,
                true,
            ),
            (
                Backend::Auto,
                &[Container, Landlock][..],
                &[Container, Landlock][..],
                Landlock,
                false,
            ),
            (
                Backend::Machine,
                &[Machine][..],
                &[Machine][..],
                Machine,
                false,
            ),
        ] {
            let mut tried = Vec::new();
            let (backend, result) = requested.select(|backend| {
                tried.push(backend);
                if unavailable.contains(&backend) {
                    Err(Error::sandbox_setup(Mechanism::Seccomp, "test failure"))
                } else {
                    Ok(())
                }
            });
            assert_eq!(tried, expected);
            assert_eq!(backend, selected);
            assert_eq!(result.is_ok(), usable);
        }
    }
}
