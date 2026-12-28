//! Unprivileged YubiKey protocol worker for `usb-gadget-supervisor`.

// Cargo's unused-dependency lint checks normal targets separately from
// integration tests. The worker_harness test uses this optional dependency.
#[cfg(all(unix, feature = "worker-harness"))]
use usb_gadget_harness as _;

#[cfg(unix)]
mod buttons;
#[cfg(any(unix, test))]
mod ccid;
mod cli;
#[cfg(any(unix, test))]
mod ctaphid;
mod diagnostics;
#[cfg(any(unix, test))]
mod display;
#[cfg(unix)]
mod functionfs;
#[cfg(any(unix, test))]
mod keepalive;
#[cfg(any(unix, test))]
mod presence;
#[cfg(any(unix, test))]
mod smartcard;
#[cfg(any(unix, test))]
mod usb_identity;
#[cfg(any(unix, test))]
mod worker_protocol;

use std::env;
use std::io;
#[cfg(unix)]
use usb_gadget_worker::unix::{STOP_REQUESTED, install_worker_signal_handlers};

fn main() {
    if let Err(error) = run() {
        eprintln!("virtual-yubikey: {error}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let options = cli::parse(env::args().skip(1))?;
    diagnostics::set_level(options.log_level);

    #[cfg(unix)]
    {
        install_worker_signal_handlers()?;
        functionfs::run_worker(options.serial, options.display, options.persistence)
    }

    #[cfg(not(unix))]
    {
        let _ = options;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the virtual YubiKey worker requires Unix handles",
        ))
    }
}
