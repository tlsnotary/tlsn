use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::Result;

use crate::topology::LaunchContext;

pub struct ServerFixture {
    path: PathBuf,
    launch: LaunchContext,
    addr: (Ipv4Addr, u16),
    handle: Option<duct::Handle>,
}

impl ServerFixture {
    /// Spawns a new server fixture.
    pub fn new(path: PathBuf, launch: LaunchContext, addr: (Ipv4Addr, u16)) -> Self {
        Self {
            path,
            launch,
            addr,
            handle: None,
        }
    }

    /// Starts the server fixture.
    pub fn start(&mut self) -> Result<()> {
        if self.handle.is_some() {
            return Ok(());
        }

        let envs = [
            ("ADDR".into(), self.addr.0.to_string().into()),
            ("PORT".into(), self.addr.1.to_string().into()),
        ];
        let handle = self
            .launch
            .command(&self.path, &[], &envs, None)
            .stderr_capture()
            .stdout_capture()
            .start()?;

        self.handle = Some(handle);

        Ok(())
    }

    /// Shuts down the server fixture.
    pub fn shutdown(&self) {
        self.handle.as_ref().inspect(|handle| {
            _ = handle.kill();
        });
    }
}

impl Drop for ServerFixture {
    fn drop(&mut self) {
        self.shutdown();
    }
}
