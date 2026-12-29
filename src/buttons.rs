//! Event-driven controls from the display HAT joystick and keys.

use crate::diagnostics::{self, Level};
use crate::functionfs::SlotEvent;
use crate::presence::USER_PRESENCE_TOUCH;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak, mpsc::Sender};
use std::thread::{self, JoinHandle};
use usb_gadget_worker_io::File;
use usb_gadget_worker_io::read_pressed;

const GPIO_V2_LINE_EVENT_SIZE: usize = 48;
const GPIO_V2_LINE_EVENT_ID_OFFSET: usize = 8;
const GPIO_V2_LINE_EVENT_RISING_EDGE: u32 = 1;

pub(crate) struct Controller {
    shutdown: UnixDatagram,
    touch_sensor: TouchSensor,
    thread: JoinHandle<io::Result<()>>,
}

#[derive(Clone)]
pub(crate) struct TouchSensor {
    lines: Arc<File>,
    idle: Arc<Mutex<Weak<Sender<SlotEvent>>>>,
}

impl TouchSensor {
    // An idle button must never keep an old USB generation alive.
    pub(crate) fn route_idle_touches(&self, sender: &Arc<Sender<SlotEvent>>) {
        *self.idle.lock().unwrap() = Arc::downgrade(sender);
    }

    fn idle_touch(&self) {
        if let Some(sender) = self.idle.lock().unwrap().upgrade() {
            let _ = sender.send(SlotEvent::Touch);
        }
    }

    pub(crate) fn is_pressed(&self) -> io::Result<bool> {
        read_pressed(&self.lines)
    }
}

impl Controller {
    pub(crate) fn start(touch_lines: File, touch_socket: PathBuf) -> io::Result<Self> {
        let touch_sensor = TouchSensor {
            lines: Arc::new(touch_lines.try_clone()?),
            idle: Arc::default(),
        };
        usb_gadget_worker::unix::set_nonblocking(&touch_lines)?;
        let (shutdown, receiver) = UnixDatagram::pair()?;
        let sensor = touch_sensor.clone();
        let thread = thread::Builder::new()
            .name("yubikey-touch".to_owned())
            .spawn(move || button_loop(touch_lines, receiver, touch_socket, sensor))?;
        Ok(Self {
            shutdown,
            touch_sensor,
            thread,
        })
    }

    pub(crate) fn touch_sensor(&self) -> TouchSensor {
        self.touch_sensor.clone()
    }

    pub(crate) fn shutdown(self) -> io::Result<()> {
        let _ = self.shutdown.send(&[0]);
        self.thread
            .join()
            .map_err(|_| io::Error::other("YubiKey touch-button thread panicked"))?
    }
}

fn button_loop(
    mut touch_lines: File,
    shutdown: UnixDatagram,
    touch_socket: PathBuf,
    sensor: TouchSensor,
) -> io::Result<()> {
    diagnostics::log(
        Level::Info,
        "button",
        "ready",
        format_args!("touch=touch-button"),
    );
    let notifier = UnixDatagram::unbound()?;
    let mut poll_fds = [
        libc::pollfd {
            fd: touch_lines.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: shutdown.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    loop {
        let Some(_) = usb_gadget_worker::unix::poll(&mut poll_fds, -1)? else {
            continue;
        };
        if poll_fds[1].revents & libc::POLLIN != 0 {
            return Ok(());
        }
        if poll_fds[0].revents & libc::POLLIN != 0 {
            drain_touch_events(&mut touch_lines, &notifier, &touch_socket, &sensor)?;
        }
        if poll_fds[0].revents & !libc::POLLIN != 0 {
            return Err(io::Error::other("touch-button descriptor failed"));
        }
    }
}

fn drain_touch_events(
    lines: &mut File,
    notifier: &UnixDatagram,
    touch_socket: &PathBuf,
    sensor: &TouchSensor,
) -> io::Result<()> {
    loop {
        let mut event = [0_u8; GPIO_V2_LINE_EVENT_SIZE];
        match lines.read(&mut event) {
            Ok(GPIO_V2_LINE_EVENT_SIZE) => {
                let id = u32::from_ne_bytes(
                    event[GPIO_V2_LINE_EVENT_ID_OFFSET..GPIO_V2_LINE_EVENT_ID_OFFSET + 4]
                        .try_into()
                        .unwrap(),
                );
                if id == GPIO_V2_LINE_EVENT_RISING_EDGE {
                    signal_touch(notifier, touch_socket, sensor);
                }
            }
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "touch-button descriptor closed",
                ));
            }
            Ok(length) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("partial GPIO edge event: {length} bytes"),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn signal_touch(notifier: &UnixDatagram, touch_socket: &PathBuf, sensor: &TouchSensor) {
    match notifier.send_to(&[USER_PRESENCE_TOUCH], touch_socket) {
        Ok(1) => diagnostics::log(
            Level::Info,
            "button",
            "touch",
            format_args!("input=joystick-center accepted=true"),
        ),
        Ok(length) => diagnostics::log(
            Level::Info,
            "button",
            "failed",
            format_args!("operation=send-touch bytes={length}"),
        ),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            sensor.idle_touch()
        }
        Err(error) => diagnostics::log(
            Level::Info,
            "button",
            "failed",
            format_args!("operation=send-touch error={error:?}"),
        ),
    }
}
