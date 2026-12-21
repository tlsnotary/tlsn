use std::ffi::{OsStr, OsString};

use anyhow::Result;

/// A Linux network namespace used by the netns topology.
#[derive(Debug, Clone)]
pub struct Namespace {
    name: String,
}

impl Namespace {
    /// Creates a new namespace handle.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
        }
    }

    /// Returns the name of the namespace.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Creates the namespace.
    pub(crate) fn create(&self) -> Result<()> {
        let output = duct::cmd!("sudo", "ip", "netns", "add", &self.name)
            .stderr_capture()
            .unchecked()
            .run()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // If the namespace already exists, delete it.
            if stderr.contains("File exists") {
                duct::cmd!("sudo", "ip", "netns", "delete", &self.name).run()?;

                // Recreate the namespace.
                return self.create();
            }

            return Err(anyhow::anyhow!(
                "Failed to create namespace {}: {}",
                self.name,
                stderr
            ));
        }

        Ok(())
    }

    /// Deletes the namespace.
    pub(crate) fn delete(&self) -> Result<()> {
        let output = duct::cmd!("sudo", "ip", "netns", "delete", &self.name)
            .stderr_capture()
            .unchecked()
            .run()?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Ignore error if the namespace doesn't exist.
            if !stderr.contains("No such file or directory") {
                return Err(anyhow::anyhow!(
                    "Failed to delete namespace {}: {}",
                    self.name,
                    stderr
                ));
            }
        }

        Ok(())
    }
}

/// Context in which a harness process is launched.
#[derive(Debug, Clone)]
pub enum LaunchContext {
    /// Run directly on the host.
    Local,
    /// Run inside a Linux network namespace.
    Netns(Namespace),
}

impl LaunchContext {
    /// Launches processes directly on the host.
    pub fn local() -> Self {
        Self::Local
    }

    /// Launches processes inside the given network namespace.
    pub fn netns(namespace: &Namespace) -> Self {
        Self::Netns(namespace.clone())
    }

    /// Returns `true` if this context launches processes directly on the host.
    pub fn is_local(&self) -> bool {
        matches!(self, Self::Local)
    }

    /// Builds a command for this launch context.
    ///
    /// `envs` are passed as environment variables in local mode and through
    /// `env` inside a netns. If `run_as_user` is set, the process is dropped
    /// back to that user inside a netns (used for headed browser runs so they
    /// can access the display); local mode already runs as the current user.
    pub fn command(
        &self,
        program: impl AsRef<OsStr>,
        args: &[OsString],
        envs: &[(OsString, OsString)],
        run_as_user: Option<&str>,
    ) -> duct::Expression {
        match self {
            Self::Local => {
                let mut command = duct::cmd(program.as_ref().to_os_string(), args.to_vec());
                for (key, value) in envs {
                    command = command.env(key, value);
                }
                command
            }
            Self::Netns(namespace) => {
                let mut argv: Vec<OsString> = vec![
                    "ip".into(),
                    "netns".into(),
                    "exec".into(),
                    namespace.name().into(),
                ];

                if let Some(user) = run_as_user {
                    argv.extend([
                        "sudo".into(),
                        "-E".into(),
                        "-u".into(),
                        user.into(),
                        "env".into(),
                    ]);
                    append_env(&mut argv, envs);
                } else if !envs.is_empty() {
                    argv.push("env".into());
                    append_env(&mut argv, envs);
                }

                argv.push(program.as_ref().to_os_string());
                argv.extend(args.iter().cloned());

                duct::cmd("sudo", argv)
            }
        }
    }
}

fn append_env(argv: &mut Vec<OsString>, envs: &[(OsString, OsString)]) {
    for (key, value) in envs {
        let mut assignment = key.clone();
        assignment.push("=");
        assignment.push(value);
        argv.push(assignment);
    }
}
