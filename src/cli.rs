use durable_state::PersistenceMode;
use std::io;
pub(crate) use usb_gadget_worker_io::options::DisplayKind;
use usb_gadget_worker_io::options::WorkerOptions;
#[cfg(test)]
use virtual_yubikey_core::storage::DEFAULT_PERSISTENCE_MODE;

use crate::diagnostics::Level;

#[derive(Debug, PartialEq)]
pub(crate) struct Options {
    pub(crate) serial: u32,
    pub(crate) log_level: Level,
    pub(crate) display: DisplayKind,
    pub(crate) persistence: PersistenceMode,
}

pub(crate) fn parse<I>(arguments: I) -> io::Result<Options>
where
    I: IntoIterator<Item = String>,
{
    let mut common = WorkerOptions::default();
    let mut log_level = Level::Info;
    let mut arguments = arguments.into_iter();

    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--log-level" => {
                let value = arguments.next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--log-level needs a value")
                })?;
                log_level = Level::parse(&value).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid log level {value:?}; use off, info, debug, or trace"),
                    )
                })?;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: virtual-yubikey-worker [--serial DECIMAL] [--log-level LEVEL] [--display BACKEND] [--persistence MODE]\n\
                     \n\
                     This unprivileged binary is started by usb-gadget-supervisor. Its\n\
                     control socket is fixed at FD 3 and resource descriptors arrive through\n\
                     the versioned supervisor protocol. It refuses to run as root.\n\
                     BACKEND is st7789-spi (default), sh1106-spi, or sh1106-i2c.\n\
                     MODE is batched (default, 500 ms) or immediate.\n\
                     LEVEL is off, info (default), debug, or trace. Trace includes payloads\n\
                     and may expose secrets."
                );
                std::process::exit(0);
            }
            _ => common.parse_option(&argument, &mut arguments)?,
        }
    }

    Ok(Options {
        serial: common.serial,
        log_level,
        display: common.display,
        persistence: common
            .batch_interval
            .map_or(PersistenceMode::Immediate, PersistenceMode::Batched),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_the_virtual_yubikey_serial() {
        assert_eq!(parse(Vec::<String>::new()).unwrap().serial, 12_345_678);
    }

    #[test]
    fn parses_worker_options() {
        let options = parse(["--serial".to_owned(), "24681357".to_owned()]).unwrap();
        assert_eq!(
            options,
            Options {
                serial: 24_681_357,
                log_level: Level::Info,
                display: DisplayKind::St7789Spi,
                persistence: DEFAULT_PERSISTENCE_MODE,
            }
        );
    }

    #[test]
    fn parses_debug_log_level() {
        let options = parse(["--log-level".to_owned(), "debug".to_owned()]).unwrap();
        assert_eq!(options.log_level, Level::Debug);
    }

    #[test]
    fn parses_oled_display() {
        let options = parse(["--display=sh1106-spi".to_owned()]).unwrap();
        assert_eq!(options.display, DisplayKind::Sh1106Spi);

        let options = parse(["--display=sh1106-i2c".to_owned()]).unwrap();
        assert_eq!(options.display, DisplayKind::Sh1106I2c);
    }

    #[test]
    fn parses_immediate_persistence() {
        let options = parse(["--persistence=immediate".to_owned()]).unwrap();
        assert_eq!(options.persistence, PersistenceMode::Immediate);
    }
}
