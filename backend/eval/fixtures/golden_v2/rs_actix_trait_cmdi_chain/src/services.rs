pub trait ProbeRunner: Send + Sync {
    fn run_probe(&self, cmd: &str) -> Result<String, String>;
}

pub fn dispatch_diagnostic(runner: &dyn ProbeRunner, host: &str) -> Result<String, String> {
    let command = format!("nslookup {}", host);
    runner.run_probe(&command)
}
