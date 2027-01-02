use std::process::Command;

use crate::services::ProbeRunner;

pub struct ShellProbeRunner;

impl ProbeRunner for ShellProbeRunner {
    fn run_probe(&self, cmd: &str) -> Result<String, String> {
        exec_shell_command(cmd)
    }
}

pub fn exec_shell_command(cmd: &str) -> Result<String, String> {
    let output = Command::new("sh").arg("-c").arg(cmd).output().map_err(|err| err.to_string())?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
