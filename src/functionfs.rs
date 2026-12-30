//! Unprivileged FunctionFS transport for the virtual YubiKey worker.

use crate::STOP_REQUESTED;
use crate::diagnostics::{self, Level};
use crate::usb_identity::UsbInterfaces;
use durable_state::{MutationReceipt, PersistenceMode};
use std::cell::Cell;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::{
    thread,
    time::{Duration, Instant},
};
use usb_gadget_worker::{EndpointLifecycle, UsbBusEvent};
use usb_gadget_worker::{
    control::{RUNTIME_DIRECTORY_ENV, Record, STATE_DIRECTORY_ENV},
    runtime::{self, Worker, required_path, stopping},
};
use usb_gadget_worker_io::File;
use virtual_yubikey_core::storage::{
    AppletPersistenceHandle, DevicePersistenceHandle, DeviceStorage, PersistentApplet,
};
use virtual_yubikey_core::{
    ApduExchange, DeviceProfile, FidoAuthenticator, FidoConfiguration, FidoProtocol,
    PresenceAuthorization,
};

const HID_KEEPALIVE_INTERVAL: Duration = Duration::from_millis(100);
const HID_PROCESSING_KEEPALIVE_DELAY: Duration = Duration::from_millis(100);
const HID_COMMAND_POLL_INTERVAL: Duration = Duration::from_millis(5);
const CCID_TOUCH_TIMEOUT: Duration = Duration::from_secs(15);
const FIDO_TOUCH_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) fn run_worker(
    serial: u32,
    display_kind: crate::cli::DisplayKind,
    persistence_mode: PersistenceMode,
) -> io::Result<()> {
    let [display_bus, display_control, touch_button, reconnect_button] =
        runtime::initial_resources([
            &["display-spi", "display-i2c"],
            &["display-control"],
            &["touch-button"],
            &["reconnect-button"],
        ])?
        .map(File::from);
    let state_directory = required_path(STATE_DIRECTORY_ENV)?;
    let runtime_directory = required_path(RUNTIME_DIRECTORY_ENV)?;
    let storage = WorkerStorage {
        touch_socket: runtime_directory.join("touch.sock"),
    };
    let (device_storage, device) = DeviceStorage::open(
        &state_directory,
        DeviceProfile::yubikey_5_8_ccid(serial),
        FidoConfiguration::default(),
    )?;
    let management = device.management();
    let usb_management = management.clone();
    let (card, authenticator) = device.separate_fido();
    let fido_state = Arc::new(Mutex::new(authenticator));
    let ccid = crate::ccid::Device::from_device(card);
    let abort = ccid.abort_handle();
    let ccid_state = Arc::new(Mutex::new(ccid));
    let snapshot_fido = fido_state.clone();
    let snapshot_ccid = ccid_state.clone();
    let persistence = device_storage.start(
        persistence_mode,
        move |applet| {
            if applet == PersistentApplet::Management {
                management.persistent_state().map_err(io::Error::other)
            } else if applet == PersistentApplet::Fido {
                snapshot_fido
                    .lock()
                    .map_err(|_| io::Error::other("FIDO state lock poisoned"))?
                    .persistent_state()
                    .map_err(io::Error::other)
            } else {
                snapshot_ccid
                    .lock()
                    .map_err(|_| io::Error::other("smart-card state lock poisoned"))?
                    .persistent_applet(applet)
            }
        },
        || STOP_REQUESTED.store(true, Ordering::Relaxed),
    )?;
    let device_handle = persistence.handle();
    let fido = device_handle.applet(PersistentApplet::Fido, fido_state);
    let smartcard = CcidPersistenceHandle {
        abort,
        state: ccid_state,
        persistence: device_handle,
    };
    let keepalive = crate::keepalive::Scheduler::start()?;
    let display = crate::display::Controller::start(display_bus, display_control, display_kind)?;
    let buttons =
        match crate::buttons::Controller::start(touch_button, storage.touch_socket.clone()) {
            Ok(buttons) => buttons,
            Err(error) => {
                let _ = display.shutdown();
                return Err(error);
            }
        };
    let worker = YubiKeyWorker {
        pending: Cell::new(None),
        active: Cell::new(UsbInterfaces::fido_ccid()),
        serial,
        fido,
        smartcard,
        storage,
        keepalive: &keepalive,
        display: &display,
        touch_sensor: buttons.touch_sensor(),
    };
    let result = runtime::run_dynamic(
        &worker,
        |publication| {
            let interfaces = UsbInterfaces::from_management(&usb_management)?;
            worker.pending.set(Some((interfaces, publication)));
            crate::usb_identity::personality(interfaces).to_cbor()
        },
        reconnect_button,
        usb_gadget_worker_io::reconnect_pressed,
    );
    drop(keepalive);
    let persistence_result = persistence.shutdown();
    let button_result = buttons.shutdown();
    let display_result = display.shutdown();
    result
        .and(persistence_result)
        .and(button_result)
        .and(display_result)
}

struct YubiKeyWorker<'a> {
    // Control transfers still target the old layout until Quiesced.
    pending: Cell<Option<(UsbInterfaces, runtime::Publication)>>,
    active: Cell<UsbInterfaces>,
    serial: u32,
    fido: AppletPersistenceHandle<FidoAuthenticator>,
    smartcard: CcidPersistenceHandle,
    storage: WorkerStorage,
    keepalive: &'a crate::keepalive::Scheduler,
    display: &'a crate::display::Controller,
    touch_sensor: crate::buttons::TouchSensor,
}

impl Worker for YubiKeyWorker<'_> {
    type Runtime = EndpointRuntime;

    fn start(
        &self,
        record: Record,
        lifecycle: Arc<EndpointLifecycle>,
    ) -> io::Result<EndpointRuntime> {
        use crate::usb_identity::{
            CCID_BULK_PACKET_SIZE, CCID_IN, CCID_INTERRUPT_IN, CCID_OUT, FIDO_IN, FIDO_OUT,
        };
        let (interfaces, publication) = self
            .pending
            .take()
            .ok_or_else(|| io::Error::other("no published personality"))?;
        let insertion = publication == runtime::Publication::Insertion;
        let hid_out = (FIDO_OUT, 3, 64);
        let hid_in = (FIDO_IN, 3, 64);
        let bulk_out = (CCID_OUT, 2, CCID_BULK_PACKET_SIZE);
        let bulk_in = (CCID_IN, 2, CCID_BULK_PACKET_SIZE);
        let interrupt = (CCID_INTERRUPT_IN, 3, 8);
        let (hid, card) = match (interfaces.fido, interfaces.ccid) {
            (true, true) => {
                let [fido_out, fido_in, ccid_out, ccid_in, ccid_notify] = runtime::endpoint_files(
                    record,
                    [hid_out, hid_in, bulk_out, bulk_in, interrupt],
                )?
                .map(File::from);
                (
                    Some([fido_out, fido_in]),
                    Some([ccid_out, ccid_in, ccid_notify]),
                )
            }
            (true, false) => (
                Some(runtime::endpoint_files(record, [hid_out, hid_in])?.map(File::from)),
                None,
            ),
            (false, true) => (
                None,
                Some(
                    runtime::endpoint_files(record, [bulk_out, bulk_in, interrupt])?
                        .map(File::from),
                ),
            ),
            (false, false) => return invalid("no USB management path"),
        };
        self.active.set(interfaces);
        // Software reconfiguration must not clear the volatile PIN block
        // or restart the CTAP reset window.
        self.smartcard
            .state
            .lock()
            .map_err(|_| io::Error::other("smart-card state lock poisoned"))?
            .start_generation(insertion)?;
        {
            let mut fido = self
                .fido
                .state()
                .lock()
                .map_err(|_| io::Error::other("FIDO state lock poisoned"))?;
            if insertion {
                fido.power_cycle();
            } else {
                fido.reset_connection();
            }
        }
        Endpoints { hid, card }.start(
            self.fido.clone(),
            self.smartcard.clone(),
            EndpointServices {
                serial: self.serial,
                storage: &self.storage,
                keepalive: self.keepalive,
                display_activity: &self.display.activity(),
                touch_sensor: self.touch_sensor.clone(),
                lifecycle,
            },
        )
    }

    fn take_replacement_request(&self, runtime: &EndpointRuntime) -> bool {
        runtime.reboot.swap(false, Ordering::AcqRel)
    }

    fn ready(&self, generation: u32) {
        let interfaces = self.active.get();
        diagnostics::log(
            Level::Info,
            "worker",
            "ready",
            format_args!(
                "serial={} generation={generation} usb_endpoints={}",
                self.serial,
                2 * u8::from(interfaces.fido) + 3 * u8::from(interfaces.ccid)
            ),
        );
    }

    fn published(&self, present: bool) -> io::Result<()> {
        diagnostics::log(
            Level::Info,
            "usb",
            "personality",
            format_args!("present={present}"),
        );
        Ok(())
    }

    fn stop(&self, runtime: EndpointRuntime) -> io::Result<()> {
        self.display
            .unbind()
            .and(runtime.shutdown())
            .and(self.smartcard.persistence.flush())
    }

    fn bus_event(
        &self,
        runtime: &EndpointRuntime,
        event: UsbBusEvent,
        activation: u64,
    ) -> io::Result<()> {
        diagnostics::log(
            Level::Info,
            "usb",
            "bus_event",
            format_args!("event={event:?} activation={activation}"),
        );
        match event {
            UsbBusEvent::Bind => self.display.bind(),
            UsbBusEvent::Unbind => self.display.unbind(),
            UsbBusEvent::Suspend => self.display.suspend(),
            UsbBusEvent::Resume => self.display.resume(),
            UsbBusEvent::Enable | UsbBusEvent::Disable if !self.active.get().ccid => Ok(()),
            UsbBusEvent::Enable | UsbBusEvent::Disable => runtime
                .notifications
                .send(SlotEvent::Bus(event == UsbBusEvent::Enable))
                .map_err(|_| io::Error::other("CCID notification endpoint stopped")),
        }
    }

    fn control_request(&self, request: &[u8]) -> io::Result<Vec<u8>> {
        respond_to_control_request(self.active.get(), &self.smartcard.abort, request)
    }
}

struct Endpoints {
    hid: Option<[File; 2]>,
    card: Option<[File; 3]>,
}

struct WorkerStorage {
    touch_socket: PathBuf,
}

#[derive(Clone)]
struct CcidPersistenceHandle {
    abort: Arc<crate::ccid::Abort>,
    state: Arc<Mutex<crate::ccid::Device>>,
    persistence: DevicePersistenceHandle,
}

struct EndpointServices<'a> {
    serial: u32,
    storage: &'a WorkerStorage,
    keepalive: &'a crate::keepalive::Scheduler,
    display_activity: &'a crate::display::Activity,
    touch_sensor: crate::buttons::TouchSensor,
    lifecycle: Arc<EndpointLifecycle>,
}

struct HidRuntime {
    reboot: Arc<AtomicBool>,
    notifications: Arc<Sender<SlotEvent>>,
    serial: u32,
    persistence: DevicePersistenceHandle,
    presence: crate::presence::Service,
    operations: Arc<FidoOperationCoordinator>,
    clock: crate::keepalive::Handle,
    lifecycle: Arc<EndpointLifecycle>,
}

struct CcidRuntime {
    reboot: Arc<AtomicBool>,
    notifications: Arc<Sender<SlotEvent>>,
    fido: AppletPersistenceHandle<FidoAuthenticator>,
    fido_operations: Arc<FidoOperationCoordinator>,
    presence: crate::presence::Service,
    clock: crate::keepalive::Handle,
    display_activity: crate::display::Activity,
    lifecycle: Arc<EndpointLifecycle>,
}

#[derive(Default)]
struct FidoOperationCoordinator {
    active: Mutex<()>,
}

impl FidoOperationCoordinator {
    fn try_begin(&self) -> io::Result<Option<MutexGuard<'_, ()>>> {
        match self.active.try_lock() {
            Ok(operation) => Ok(Some(operation)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Poisoned(_)) => Err(io::Error::other("FIDO operation lock poisoned")),
        }
    }
}

struct EndpointRuntime {
    notifications: Arc<Sender<SlotEvent>>,
    threads: Vec<runtime::EndpointThread>,
    reboot: Arc<AtomicBool>,
}

impl EndpointRuntime {
    fn shutdown(self) -> io::Result<()> {
        drop(self.notifications);
        runtime::join_endpoints(self.threads)
    }
}

impl Endpoints {
    fn start(
        self,
        fido: AppletPersistenceHandle<FidoAuthenticator>,
        ccid: CcidPersistenceHandle,
        services: EndpointServices<'_>,
    ) -> io::Result<EndpointRuntime> {
        let EndpointServices {
            serial,
            storage,
            keepalive,
            display_activity,
            touch_sensor,
            lifecycle,
        } = services;
        let mut threads = Vec::new();
        let reboot = Arc::new(AtomicBool::new(false));
        let (notification_tx, notification_rx) = mpsc::channel();
        let notification_tx = Arc::new(notification_tx);
        touch_sensor.route_idle_touches(&notification_tx);
        let presence = crate::presence::Service::new(
            storage.touch_socket.clone(),
            display_activity.clone(),
            touch_sensor,
        );
        let fido_operations = Arc::new(FidoOperationCoordinator::default());

        let management_persistence = ccid.persistence.clone();
        if let Some([ccid_out, ccid_in, mut ccid_interrupt]) = self.card {
            // A host may stop polling interrupt IN. Keep the slot and its
            // inactivity timer running, coalescing notifications to the latest state.
            let (wake, pending) = mpsc::sync_channel(1);
            let inserted = Arc::new(AtomicBool::new(false));
            let slot = ccid.state.clone();
            let slot_thread = runtime::spawn_endpoint("ccid-slot", {
                let inserted = inserted.clone();
                move || {
                    serve_slot_events(notification_rx, slot, |present| {
                        inserted.store(present, Ordering::Release);
                        let _ = wake.try_send(());
                    })
                }
            })?;
            let notification_thread = runtime::spawn_endpoint("ccid-notify", move || {
                while pending.recv().is_ok() && !stopping() {
                    let present = inserted.load(Ordering::Acquire);
                    write_transfer(&mut ccid_interrupt, &[0x50, 0x02 | u8::from(present)])?;
                    diagnostics::log(
                        Level::Debug,
                        "ccid",
                        "slot_change_notification",
                        format_args!("slot=0 present={present} changed=true"),
                    );
                }
                Ok(())
            })?;

            // Keep OUT reception independent of IN completion. A host whose read
            // fills exactly may consume a trailing IN ZLP only during its next
            // exchange, after it has sent that exchange's OUT command.
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            let ccid_reply_thread =
                runtime::spawn_endpoint("ccid-in", move || serve_ccid_replies(ccid_in, reply_rx))?;

            let ccid_thread = runtime::spawn_endpoint("ccid-usb", {
                let reboot = reboot.clone();
                let notifications = notification_tx.clone();
                let clock = keepalive.handle();
                let display_activity = display_activity.clone();
                let presence = presence.clone();
                let fido = fido.clone();
                let fido_operations = Arc::clone(&fido_operations);
                let lifecycle = Arc::clone(&lifecycle);
                move || {
                    let runtime = CcidRuntime {
                        reboot,
                        notifications,
                        fido,
                        fido_operations,
                        presence,
                        clock,
                        display_activity,
                        lifecycle,
                    };
                    serve_ccid(ccid_out, reply_tx, ccid, runtime)
                }
            })?;

            threads.extend([
                slot_thread,
                notification_thread,
                ccid_thread,
                ccid_reply_thread,
            ]);
        }
        if let Some([fido_out, fido_in]) = self.hid {
            let fido_thread = runtime::spawn_endpoint("fido-hid", {
                let runtime = HidRuntime {
                    reboot: reboot.clone(),
                    notifications: notification_tx.clone(),
                    serial,
                    persistence: management_persistence,
                    presence,
                    operations: fido_operations,
                    clock: keepalive.handle(),
                    lifecycle,
                };
                move || serve_hid(fido_out, fido_in, fido, runtime)
            })?;
            threads.push(fido_thread);
        }
        Ok(EndpointRuntime {
            notifications: notification_tx,
            threads,
            reboot,
        })
    }
}

fn respond_to_control_request(
    interfaces: UsbInterfaces,
    abort: &crate::ccid::Abort,
    request: &[u8],
) -> io::Result<Vec<u8>> {
    let setup: &[u8; 8] = request
        .get(..8)
        .ok_or_else(|| data_error("truncated USB control request"))?
        .try_into()
        .unwrap();
    let request_type = setup[0];
    let request_code = setup[1];
    let value = u16::from_le_bytes(setup[2..4].try_into().unwrap());
    let index = u16::from_le_bytes(setup[4..6].try_into().unwrap());
    let length = u16::from_le_bytes(setup[6..8].try_into().unwrap()) as usize;
    let output = &request[8..];
    if request_type & 0x80 == 0 {
        if output.len() != length {
            return invalid("USB control OUT data length differs from wLength");
        }
    } else if !output.is_empty() {
        return invalid("USB control IN request carries OUT data");
    }

    let answer: Option<Vec<u8>> = match (request_type, request_code, value, index) {
        (0x81, 0x06, 0x2200, interface)
            if interfaces.fido && interface == crate::usb_identity::FIDO_INTERFACE as u16 =>
        {
            Some(crate::usb_identity::FIDO_REPORT_DESCRIPTOR.to_vec())
        }
        (0x81, 0x06, 0x2100, interface)
            if interfaces.fido && interface == crate::usb_identity::FIDO_INTERFACE as u16 =>
        {
            Some(crate::usb_identity::FIDO_HID_DESCRIPTOR.to_vec())
        }
        (0xa1, 0x02, _, interface)
            if interfaces.fido && interface == crate::usb_identity::FIDO_INTERFACE as u16 =>
        {
            Some(vec![0])
        }
        (0xa1, 0x03, _, interface)
            if interfaces.fido && interface == crate::usb_identity::FIDO_INTERFACE as u16 =>
        {
            Some(vec![1])
        }
        (0x21, 0x0a | 0x0b, _, interface)
            if interfaces.fido
                && interface == crate::usb_identity::FIDO_INTERFACE as u16
                && output.is_empty() =>
        {
            return Ok(vec![1]);
        }
        (0x21, 0x01, value, interface)
            if interfaces.ccid
                && value & 0xff == 0
                && interface == interfaces.ccid_interface() as u16
                && output.is_empty() =>
        {
            abort.request((value >> 8) as u8);
            return Ok(vec![1]);
        }
        (0xa1, 0x02, _, interface)
            if interfaces.ccid && interface == interfaces.ccid_interface() as u16 =>
        {
            Some(4_000_u32.to_le_bytes().to_vec())
        }
        (0xa1, 0x03, _, interface)
            if interfaces.ccid && interface == interfaces.ccid_interface() as u16 =>
        {
            Some(307_200_u32.to_le_bytes().to_vec())
        }
        _ => None,
    };
    match answer {
        Some(mut bytes) => {
            bytes.truncate(length);
            let mut response = Vec::with_capacity(1 + bytes.len());
            response.push(2);
            response.extend_from_slice(&bytes);
            Ok(response)
        }
        None => Ok(vec![0]),
    }
}

pub(crate) enum SlotEvent {
    Bus(bool),
    Settings,
    Touch,
}

/// Sleep until a slot event or the next possible inactivity deadline.
fn serve_slot_events(
    events: Receiver<SlotEvent>,
    card: Arc<Mutex<crate::ccid::Device>>,
    notify: impl Fn(bool),
) -> io::Result<()> {
    let mut reported = None;
    let mut timeout = None;
    while !stopping() {
        let event = if let Some(duration) = timeout {
            match events.recv_timeout(duration) {
                Ok(event) => event,
                Err(RecvTimeoutError::Timeout) => SlotEvent::Settings,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        } else {
            let Ok(event) = events.recv() else { break };
            event
        };
        match event {
            SlotEvent::Bus(false) => {
                reported = None;
                timeout = None;
                continue;
            }
            SlotEvent::Bus(true) => reported = None,
            _ if reported.is_none() => continue,
            _ => {}
        }
        let (present, remaining) = card
            .lock()
            .map_err(|_| io::Error::other("smart-card state lock poisoned"))?
            .update_slot(matches!(event, SlotEvent::Touch), Instant::now())?;
        timeout = remaining;
        if reported != Some(present) {
            notify(present);
            reported = Some(present);
        }
    }
    Ok(())
}

fn serve_ccid(
    mut output: File,
    replies_out: SyncSender<CcidReply>,
    ccid: CcidPersistenceHandle,
    runtime: CcidRuntime,
) -> io::Result<()> {
    let CcidRuntime {
        reboot,
        notifications,
        fido,
        fido_operations,
        presence,
        clock,
        display_activity,
        lifecycle,
    } = runtime;
    // Fetch a header packet, then request exactly the remaining frame bytes.
    // Neither read depends on a host-supplied terminating ZLP.
    let mut request = [0_u8; crate::ccid::MAX_CCID_MESSAGE_LENGTH];
    let mut activation = 0;
    while let Some(next_activation) = lifecycle.wait_for_activation_after(activation) {
        activation = next_activation;
        loop {
            if stopping() {
                return Ok(());
            }
            let read_length = ccid
                .state
                .lock()
                .map_err(|_| io::Error::other("smart-card state lock poisoned"))?
                .next_read_length();
            match output.read(&mut request[..read_length]) {
                // Consume a trailing ZLP without treating it as a CCID
                // command or appending anything to the partial-frame buffer.
                Ok(0) => {}
                Ok(length) => {
                    ccid.persistence.check_health()?;
                    let _activity = display_activity.begin();
                    let (
                        replies,
                        applet_mutation,
                        force_fido,
                        fido_mutations,
                        config_changed,
                        restart,
                    ) = {
                        let mut state = ccid
                            .state
                            .lock()
                            .map_err(|_| io::Error::other("smart-card state lock poisoned"))?;
                        let mut fido_error = None;
                        let mut fido_mutations = Vec::new();
                        let mut force_fido = false;
                        let replies = state.receive_with_keepalives(
                            &request[..length],
                            &clock,
                            || {
                                let granted = presence.wait_for(CCID_TOUCH_TIMEOUT, || {
                                    Ok(if stopping() || ccid.abort.pending() {
                                        crate::presence::WaitControl::Cancel
                                    } else {
                                        crate::presence::WaitControl::Continue
                                    })
                                })?;
                                Ok(granted && !ccid.abort.pending())
                            },
                            &mut |protocol, request| {
                                force_fido |= matches!(protocol, FidoProtocol::U2f)
                                    || requires_ctap_flush(request);
                                match exchange_shared_fido(
                                    &fido,
                                    &fido_operations,
                                    &presence,
                                    Some(&ccid.abort),
                                    protocol,
                                    request,
                                ) {
                                    Ok((response, mutation)) => {
                                        fido_mutations.extend(mutation);
                                        response
                                    }
                                    Err(error) => {
                                        fido_error = Some(error);
                                        vec![0x7f]
                                    }
                                }
                            },
                            |keepalive| {
                                if ccid.abort.pending() {
                                    return Ok(());
                                }
                                queue_ccid_reply(&replies_out, keepalive.to_vec(), None)
                            },
                        )?;
                        if let Some(error) = fido_error {
                            return Err(error);
                        }
                        let changed = state.take_persistent_applets();
                        let config_changed = changed.contains(&PersistentApplet::Management);
                        force_fido |= config_changed || changed.contains(&PersistentApplet::Oath);
                        let applet_mutation = ccid.persistence.record_mutations(changed)?;
                        (
                            replies,
                            applet_mutation,
                            force_fido,
                            fido_mutations,
                            config_changed,
                            state.take_management_reboot(),
                        )
                    };
                    // The one writer may snapshot CCID as well as FIDO. Wait or
                    // force durability only after releasing both runtime locks.
                    if force_fido && (applet_mutation.is_some() || !fido_mutations.is_empty()) {
                        fido.flush()?;
                    }
                    if let Some(mutation) = applet_mutation {
                        mutation.wait()?;
                    }
                    for mutation in fido_mutations {
                        mutation.wait()?;
                    }
                    ccid.persistence.check_health()?;
                    // Let the writer signal only after the final bulk-IN transfer.
                    let mut replies = replies.into_iter().peekable();
                    while let Some(mut reply) = replies.next() {
                        let aborted = ccid.abort.intercept(&mut reply);
                        let signal = (restart && !aborted && replies.peek().is_none())
                            .then(|| reboot.clone());
                        queue_ccid_reply(&replies_out, reply, signal)?;
                    }
                    if config_changed {
                        let _ = notifications.send(SlotEvent::Settings);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if endpoint_is_unavailable(&error) => break,
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn serve_hid(
    output: File,
    mut input: File,
    fido: AppletPersistenceHandle<FidoAuthenticator>,
    runtime: HidRuntime,
) -> io::Result<()> {
    let HidRuntime {
        reboot,
        notifications,
        serial,
        persistence,
        presence,
        operations,
        clock,
        lifecycle,
    } = runtime;
    let reports = HidReader::start(output, lifecycle)?;
    let result = (|| {
        let receiver = reports.receiver();
        let management = fido
            .state()
            .lock()
            .map_err(|_| io::Error::other("FIDO state lock poisoned"))?
            .management()
            .ok_or_else(|| io::Error::other("missing shared Management state"))?;
        let mut ctaphid = crate::ctaphid::Device::with_management(
            virtual_yubikey_core::DeviceProfile::yubikey_5_8_ccid(serial),
            management,
        );
        while !stopping() {
            let timeout = ctaphid
                .deadline()
                .map_or(Duration::from_millis(250), |deadline| {
                    deadline.saturating_duration_since(Instant::now())
                });
            let received = receiver.recv_timeout(timeout);
            if let Some(error) = ctaphid.expire(Instant::now()) {
                write_transfer(&mut input, &error)?;
            }
            let report = match received {
                Ok(Ok(report)) => report,
                Ok(Err(error)) => return Err(error),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) if stopping() => {
                    return Ok(());
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::other("FIDO OUT reader stopped"));
                }
            };
            match report.len() {
                0 => {}
                length if length != crate::ctaphid::REPORT_SIZE => {
                    diagnostics::log(
                        Level::Info,
                        "ctaphid",
                        "report_rejected",
                        format_args!("reason=invalid_length length={length}"),
                    );
                }
                _ => {
                    persistence.check_health()?;
                    let report: [u8; crate::ctaphid::REPORT_SIZE] = report.try_into().unwrap();
                    diagnostics::log(
                        Level::Debug,
                        "ctaphid",
                        "report",
                        format_args!(
                            "channel={:08x} command={:02x}",
                            u32::from_be_bytes(report[0..4].try_into().unwrap()),
                            report[4]
                        ),
                    );
                    let mut mutation = None;
                    let mut command_error = None;
                    let channel = u32::from_be_bytes(report[0..4].try_into().unwrap());
                    let mut command_io = HidCommand {
                        input: &mut input,
                        reports: receiver,
                        channel,
                        clock: &clock,
                        resync: None,
                    };
                    let mut replies = ctaphid.receive(&report, |protocol, request| {
                        if matches!(protocol, FidoProtocol::U2f) {
                            return match exchange_shared_fido(
                                &fido, &operations, &presence, None, protocol, request,
                            ) {
                                Ok((response, receipt)) => {
                                    mutation = receipt;
                                    let flush_result = if mutation.is_some() {
                                        fido.flush()
                                    } else {
                                        Ok(())
                                    };
                                    if let Err(error) = flush_result {
                                        command_error = Some(error);
                                        return vec![0x6f, 0];
                                    }
                                    response
                                }
                                Err(error) => {
                                    command_error = Some(error);
                                    vec![0x6f, 0]
                                }
                            };
                        }
                        let command = request.first().copied().unwrap_or_default();
                        diagnostics::log(
                            Level::Info,
                            "ctap2",
                            "request",
                            format_args!(
                                "command=0x{command:02x} name={} cbor_length={}",
                                if request.is_empty() {
                                    "missing"
                                } else {
                                    ctap_command_name(command)
                                },
                                request.len().saturating_sub(1)
                            ),
                        );
                        let _operation = match operations.try_begin() {
                            Ok(Some(operation)) => operation,
                            Ok(None) => {
                                diagnostics::log(
                                    Level::Info,
                                    "ctap2",
                                    "request_busy",
                                    format_args!("command=0x{command:02x} transport=hid"),
                                );
                                return vec![0x06];
                            }
                            Err(error) => {
                                command_error = Some(error);
                                return vec![0x7f];
                            }
                        };
                        if let Some(algorithms) =
                            FidoAuthenticator::make_credential_algorithms(request)
                        {
                            diagnostics::log(
                                Level::Info,
                                "ctap2",
                                "make_credential_algorithms",
                                format_args!("algorithms={algorithms:?}"),
                            );
                        }
                        let selected_algorithm = match fido.state().lock() {
                            Ok(state) => state.selected_make_credential_algorithm(request),
                            Err(_) => {
                                command_error = Some(io::Error::other("FIDO state lock poisoned"));
                                return vec![0x7f];
                            }
                        };
                        if let Some(algorithm) = selected_algorithm {
                            diagnostics::log(
                                Level::Info,
                                "ctap2",
                                "make_credential_algorithm_selected",
                                format_args!(
                                    "algorithm={} cose={}",
                                    algorithm.name(),
                                    algorithm.cose_identifier()
                                ),
                            );
                        }
                        let response = match exchange_persistent_fido_with_keepalives(
                            &fido, &mut command_io, request, &presence,
                        ) {
                            Ok((response, receipt)) => {
                                mutation = receipt;
                                response
                            }
                            Err(error) => {
                                command_error = Some(error);
                                vec![0x7f]
                            }
                        };
                        if command_io.resync.is_some() {
                            return response;
                        }
                        let status = response.first().copied().unwrap_or_default();
                        diagnostics::log(
                            Level::Info,
                            "ctap2",
                            "response",
                            format_args!(
                                "command=0x{command:02x} status=0x{status:02x} name={} cbor_length={}",
                                if response.is_empty() {
                                    "missing"
                                } else {
                                    ctap_status_name(status)
                                },
                                response.len().saturating_sub(1)
                            ),
                        );
                        response
                    });
                    // INIT replaces the interrupted CBOR reply, unlike CANCEL.
                    if let Some(init) = command_io.resync {
                        replies = ctaphid.receive(&init, |_, _| unreachable!());
                    }
                    if ctaphid.take_management_change() {
                        persistence.record_mutations([PersistentApplet::Management])?;
                        persistence.flush()?;
                        let _ = notifications.send(SlotEvent::Settings);
                    }
                    if let Some(mutation) = mutation {
                        mutation.wait()?;
                    }
                    if let Some(error) = command_error {
                        return Err(error);
                    }
                    persistence.check_health()?;
                    let mut completed = !replies.is_empty();
                    for reply in replies {
                        completed &= write_transfer(&mut input, &reply)?;
                    }
                    if ctaphid.take_management_reboot() && completed {
                        reboot.store(true, Ordering::Release);
                    }
                }
            }
        }
        Ok(())
    })();
    if result.is_err() {
        // Let the control loop retire the reader before waiting for it.
        STOP_REQUESTED.store(true, Ordering::Relaxed);
    }
    let reader_result = reports.shutdown();
    result.and(reader_result)
}

struct HidReader {
    receiver: Receiver<io::Result<Vec<u8>>>,
    thread: thread::JoinHandle<()>,
}

impl HidReader {
    fn start(mut output: File, lifecycle: Arc<EndpointLifecycle>) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("fido-out".to_owned())
            .spawn(move || {
                let mut report = [0_u8; crate::ctaphid::REPORT_SIZE];
                let mut activation = 0;
                while let Some(next_activation) = lifecycle.wait_for_activation_after(activation) {
                    activation = next_activation;
                    loop {
                        if stopping() {
                            return;
                        }
                        match output.read(&mut report) {
                            Ok(length) => {
                                if sender.send(Ok(report[..length].to_vec())).is_err() {
                                    return;
                                }
                            }
                            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                            Err(error) if endpoint_is_unavailable(&error) => break,
                            Err(error) => {
                                let _ = sender.send(Err(error));
                                return;
                            }
                        }
                    }
                }
            })?;
        Ok(Self { receiver, thread })
    }

    fn receiver(&self) -> &Receiver<io::Result<Vec<u8>>> {
        &self.receiver
    }

    fn shutdown(self) -> io::Result<()> {
        drop(self.receiver);
        self.thread
            .join()
            .map_err(|_| io::Error::other("FIDO OUT reader thread panicked"))
    }
}

fn requires_ctap_flush(request: &[u8]) -> bool {
    // Persist counters, PIN state, reset and configuration before either
    // transport acknowledges the change, even in batched mode.
    matches!(request.first(), Some(0x02 | 0x06 | 0x07 | 0x08 | 0x0d))
}

fn exchange_persistent_fido_with_keepalives(
    fido: &AppletPersistenceHandle<FidoAuthenticator>,
    command: &mut HidCommand<'_>,
    request: &[u8],
    presence: &crate::presence::Service,
) -> io::Result<(Vec<u8>, Option<MutationReceipt>)> {
    let follows_user_presence = FidoAuthenticator::requires_user_presence(request);
    if follows_user_presence {
        match wait_for_touch(command, presence)? {
            crate::presence::WaitOutcome::Granted => {}
            crate::presence::WaitOutcome::Cancelled => return Ok((vec![0x2d], None)),
            crate::presence::WaitOutcome::TimedOut => return Ok((vec![0x2f], None)),
        }
    }
    let mut state = fido
        .state()
        .lock()
        .map_err(|_| io::Error::other("FIDO state lock poisoned"))?;
    let response =
        exchange_fido_with_keepalives(command, &mut state, request, follows_user_presence)?;
    let mutation = state
        .take_persistent_change()
        .then(|| fido.record_mutation())
        .transpose()?;
    drop(state);
    if requires_ctap_flush(request) && mutation.is_some() {
        fido.flush()?;
    }
    Ok((response, mutation))
}

fn exchange_shared_fido(
    fido: &AppletPersistenceHandle<FidoAuthenticator>,
    operations: &FidoOperationCoordinator,
    presence: &crate::presence::Service,
    abort: Option<&crate::ccid::Abort>,
    protocol: FidoProtocol,
    request: &[u8],
) -> io::Result<(Vec<u8>, Option<MutationReceipt>)> {
    // Metadata only: do not log challenges, AppIDs, handles or response payloads.
    static TRACE_EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let trace =
        (matches!(protocol, FidoProtocol::U2f) && diagnostics::enabled(Level::Debug)).then(|| {
            let started = Instant::now();
            let epoch = *TRACE_EPOCH.get_or_init(|| started);
            (
                started,
                started.saturating_duration_since(epoch).as_micros(),
            )
        });
    let result = exchange_shared_fido_inner(fido, operations, presence, abort, protocol, request);
    if let Some((started, start_us)) = trace {
        let duration_us = started.elapsed().as_micros();
        let instruction = request.get(1).copied().unwrap_or_default();
        let control = request.get(2).copied().unwrap_or_default();
        match &result {
            Ok((response, _)) => {
                let status = response
                    .get(response.len().saturating_sub(2)..)
                    .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
                    .map(u16::from_be_bytes)
                    .unwrap_or_default();
                diagnostics::log(
                    Level::Debug,
                    "u2f",
                    "poll",
                    format_args!(
                        "ins=0x{instruction:02x} control=0x{control:02x} start_us={start_us} duration_us={duration_us} status=0x{status:04x}"
                    ),
                );
            }
            Err(error) => diagnostics::log(
                Level::Debug,
                "u2f",
                "poll_failed",
                format_args!(
                    "ins=0x{instruction:02x} control=0x{control:02x} start_us={start_us} duration_us={duration_us} kind={:?}",
                    error.kind()
                ),
            ),
        }
    }
    result
}

fn exchange_shared_fido_inner(
    fido: &AppletPersistenceHandle<FidoAuthenticator>,
    operations: &FidoOperationCoordinator,
    presence: &crate::presence::Service,
    abort: Option<&crate::ccid::Abort>,
    protocol: FidoProtocol,
    request: &[u8],
) -> io::Result<(Vec<u8>, Option<MutationReceipt>)> {
    let command = request.first().copied().unwrap_or_default();
    let _operation = match operations.try_begin()? {
        Some(operation) => operation,
        None => {
            diagnostics::log(
                Level::Info,
                "ctap2",
                "request_busy",
                format_args!("command=0x{command:02x} protocol={protocol:?}"),
            );
            return Ok((
                if matches!(protocol, FidoProtocol::U2f) {
                    vec![0x69, 0x85]
                } else {
                    vec![0x06]
                },
                None,
            ));
        }
    };

    if matches!(protocol, FidoProtocol::U2f) {
        let response = {
            let mut state = fido
                .state()
                .lock()
                .map_err(|_| io::Error::other("FIDO state lock poisoned"))?;
            state.exchange_u2f(request, PresenceAuthorization::Absent)
        };
        let mut touched = false;
        let response = match response {
            ApduExchange::Complete(response) => response,
            ApduExchange::PresenceRequired(_) => {
                // CTAP1 clients poll after 6985; never send CTAP2 keepalive packets.
                if !presence.poll_u2f_presence()? {
                    return Ok((vec![0x69, 0x85], None));
                }
                touched = true;
                let mut state = fido
                    .state()
                    .lock()
                    .map_err(|_| io::Error::other("FIDO state lock poisoned"))?;
                match state.exchange_u2f(request, PresenceAuthorization::Granted) {
                    ApduExchange::Complete(response) => response,
                    ApduExchange::PresenceRequired(_) => {
                        return Err(io::Error::other("U2F requested another touch"));
                    }
                }
            }
        };
        if touched && response.ends_with(&[0x90, 0x00]) {
            presence.complete_u2f_presence()?;
        }
        let mut state = fido
            .state()
            .lock()
            .map_err(|_| io::Error::other("FIDO state lock poisoned"))?;
        let mutation = state
            .take_persistent_change()
            .then(|| fido.record_mutation())
            .transpose()?;
        return Ok((response, mutation));
    }

    let requires_presence = FidoAuthenticator::requires_user_presence(request);
    if requires_presence {
        match presence.wait_for_outcome(FIDO_TOUCH_TIMEOUT, || {
            Ok(
                if stopping() || abort.is_some_and(crate::ccid::Abort::pending) {
                    crate::presence::WaitControl::Cancel
                } else {
                    crate::presence::WaitControl::Continue
                },
            )
        })? {
            crate::presence::WaitOutcome::Granted => {}
            crate::presence::WaitOutcome::Cancelled => return Ok((vec![0x2d], None)),
            crate::presence::WaitOutcome::TimedOut => return Ok((vec![0x2f], None)),
        }
    }

    let mut state = fido
        .state()
        .lock()
        .map_err(|_| io::Error::other("FIDO state lock poisoned"))?;
    if abort.is_some_and(crate::ccid::Abort::pending) {
        return Ok((vec![0x2d], None));
    }
    let response = state.exchange_with_presence(
        request,
        if requires_presence {
            PresenceAuthorization::Granted
        } else {
            PresenceAuthorization::Absent
        },
    );
    let mutation = state
        .take_persistent_change()
        .then(|| fido.record_mutation())
        .transpose()?;
    drop(state);
    Ok((response, mutation))
}

fn exchange_fido_with_keepalives(
    command: &mut HidCommand<'_>,
    fido: &mut FidoAuthenticator,
    request: &[u8],
    follows_user_presence: bool,
) -> io::Result<Vec<u8>> {
    let channel = command.channel;
    // ClientPIN has no user-presence wait. Execute it on the authoritative
    // state: cancelling a speculative clone must not roll back a wrong PIN
    // attempt or a PIN change. The caller persists mutations before replying.
    if request.first() == Some(&0x06) {
        return Ok(fido.exchange(request));
    }
    let initial_delay = if follows_user_presence {
        Duration::ZERO
    } else {
        HID_PROCESSING_KEEPALIVE_DELAY
    };
    let keepalives = command
        .clock
        .subscribe(initial_delay, HID_KEEPALIVE_INTERVAL)?;
    let started = Instant::now();
    let mut staged = fido.clone();
    let request = request.to_vec();
    let (result_tx, result_rx) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("fido-command".to_owned())
        .spawn(move || {
            let response = staged.exchange_with_presence(
                &request,
                if follows_user_presence {
                    PresenceAuthorization::Granted
                } else {
                    PresenceAuthorization::Absent
                },
            );
            let _ = result_tx.send((staged, response));
        })?;

    let mut processing_keepalives = 0_u64;
    loop {
        if command.interrupted()? {
            diagnostics::log(
                Level::Info,
                "ctaphid",
                "processing_cancelled",
                format_args!(
                    "channel={channel:08x} elapsed_ms={}",
                    started.elapsed().as_millis()
                ),
            );
            return Ok(vec![0x2d]);
        }

        match result_rx.try_recv() {
            Ok((completed, response)) => {
                *fido = completed;
                if processing_keepalives != 0 {
                    diagnostics::log(
                        Level::Info,
                        "ctaphid",
                        "processing_complete",
                        format_args!(
                            "channel={channel:08x} keepalives={processing_keepalives} elapsed_ms={}",
                            started.elapsed().as_millis()
                        ),
                    );
                }
                return Ok(response);
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                return Err(io::Error::other("FIDO command thread returned no response"));
            }
        }

        if keepalives.tick_due() {
            if processing_keepalives == 0 {
                diagnostics::log(
                    Level::Info,
                    "ctaphid",
                    "processing_started",
                    format_args!("channel={channel:08x}"),
                );
            }
            write_transfer(
                command.input,
                &crate::ctaphid::keepalive(channel, crate::ctaphid::KeepaliveStatus::Processing),
            )?;
            processing_keepalives += 1;
        }
        thread::sleep(HID_COMMAND_POLL_INTERVAL);
    }
}

fn wait_for_touch(
    command: &mut HidCommand<'_>,
    presence: &crate::presence::Service,
) -> io::Result<crate::presence::WaitOutcome> {
    let channel = command.channel;
    let keepalives = command
        .clock
        .subscribe(Duration::ZERO, HID_KEEPALIVE_INTERVAL)?;
    presence.wait_for_outcome(FIDO_TOUCH_TIMEOUT, || {
        if stopping() {
            return Ok(crate::presence::WaitControl::Cancel);
        }
        if command.interrupted()? {
            diagnostics::log(
                Level::Info,
                "fido",
                "user_presence_cancelled",
                format_args!("channel={channel:08x}"),
            );
            return Ok(crate::presence::WaitControl::Cancel);
        }

        if keepalives.tick_due() {
            write_transfer(
                command.input,
                &crate::ctaphid::keepalive(
                    channel,
                    crate::ctaphid::KeepaliveStatus::UserPresenceNeeded,
                ),
            )?;
        }
        Ok(crate::presence::WaitControl::Continue)
    })
}

struct HidCommand<'a> {
    input: &'a mut File,
    reports: &'a Receiver<io::Result<Vec<u8>>>,
    channel: u32,
    clock: &'a crate::keepalive::Handle,
    resync: Option<[u8; crate::ctaphid::REPORT_SIZE]>,
}

impl HidCommand<'_> {
    fn interrupted(&mut self) -> io::Result<bool> {
        use crate::ctaphid::{DuringCommand, during_command};
        let bytes = match self.reports.try_recv() {
            Ok(result) => result?,
            Err(TryRecvError::Empty) => return Ok(false),
            Err(TryRecvError::Disconnected) if stopping() => return Ok(true),
            Err(TryRecvError::Disconnected) => {
                return Err(io::Error::other("FIDO OUT reader stopped"));
            }
        };
        let Ok(report) = bytes.as_slice().try_into() else {
            return Ok(false);
        };
        match during_command(report, self.channel) {
            DuringCommand::Ignore => {}
            DuringCommand::Respond(reply) => {
                write_transfer(self.input, &reply)?;
            }
            DuringCommand::Cancel => return Ok(true),
            DuringCommand::Resync => {
                self.resync = Some(*report);
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn ctap_command_name(command: u8) -> &'static str {
    match command {
        0x01 => "make_credential",
        0x02 => "get_assertion",
        0x04 => "get_info",
        0x06 => "client_pin",
        0x07 => "reset",
        0x08 => "get_next_assertion",
        0x09 => "bio_enrollment",
        0x0a => "credential_management",
        0x0b => "selection",
        0x0c => "large_blobs",
        0x0d => "config",
        _ => "unknown",
    }
}

fn ctap_status_name(status: u8) -> &'static str {
    match status {
        0x00 => "ok",
        0x01 => "invalid_command",
        0x02 => "invalid_parameter",
        0x03 => "invalid_length",
        0x06 => "channel_busy",
        0x11 => "cbor_unexpected_type",
        0x12 => "invalid_cbor",
        0x14 => "missing_parameter",
        0x27 => "operation_denied",
        0x2d => "keepalive_cancel",
        0x2e => "no_credentials",
        0x2f => "user_action_timeout",
        0x31 => "pin_invalid",
        0x32 => "pin_blocked",
        0x33 => "pin_auth_invalid",
        0x35 => "pin_not_set",
        0x36 => "pin_required",
        0x37 => "pin_policy_violation",
        0x7f => "other",
        _ => "unknown",
    }
}

struct CcidReply {
    bytes: Vec<u8>,
    reboot: Option<Arc<AtomicBool>>,
}

fn queue_ccid_reply(
    sender: &SyncSender<CcidReply>,
    bytes: Vec<u8>,
    reboot: Option<Arc<AtomicBool>>,
) -> io::Result<()> {
    sender
        .send(CcidReply { bytes, reboot })
        .map_err(|_| io::Error::other("CCID response writer stopped"))
}

fn serve_ccid_replies(mut input: impl Write, replies: Receiver<CcidReply>) -> io::Result<()> {
    while let Ok(reply) = replies.recv() {
        if write_ccid_transfer(&mut input, &reply.bytes)?
            && let Some(reboot) = reply.reboot
        {
            reboot.store(true, Ordering::Release);
        }
    }
    Ok(())
}

fn write_ccid_transfer(file: &mut impl Write, bytes: &[u8]) -> io::Result<bool> {
    if !write_transfer(file, bytes)? {
        return Ok(false);
    }
    // CCID 1.1 section 3.1 requires a ZLP after every bulk-IN message
    // ending on a full packet, independently of the host's read-buffer size.
    if !bytes.is_empty()
        && bytes
            .len()
            .is_multiple_of(crate::usb_identity::CCID_BULK_PACKET_SIZE as usize)
    {
        return write_transfer(file, &[]);
    }
    Ok(true)
}

/// A cancelled transfer retires normally but cannot acknowledge a reboot.
fn write_transfer(file: &mut impl Write, bytes: &[u8]) -> io::Result<bool> {
    loop {
        match file.write(bytes) {
            Ok(length) if length == bytes.len() => return Ok(true),
            Ok(length) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!(
                        "FunctionFS accepted {length} of {} bytes in one transfer",
                        bytes.len()
                    ),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if endpoint_is_unavailable(&error) => return Ok(false),
            Err(error) => return Err(error),
        }
    }
}

fn endpoint_is_unavailable(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(11 | 19 | 32 | 108))
}

fn invalid<T>(message: impl Into<String>) -> io::Result<T> {
    Err(data_error(message))
}

fn data_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pending_zlp_does_not_prevent_queuing_the_next_command_response() {
        struct Endpoint {
            written: mpsc::Sender<usize>,
            release_zlp: Receiver<()>,
        }
        impl Write for Endpoint {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.written.send(bytes.len()).unwrap();
                if bytes.is_empty() {
                    self.release_zlp.recv().unwrap();
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (written, observed) = mpsc::channel();
        let (release, release_zlp) = mpsc::channel();
        let (sender, replies) = mpsc::sync_channel(1);
        let writer = thread::spawn(move || {
            serve_ccid_replies(
                Endpoint {
                    written,
                    release_zlp,
                },
                replies,
            )
        });
        let reboot = Arc::new(AtomicBool::new(false));
        queue_ccid_reply(&sender, vec![0; 64], Some(reboot.clone())).unwrap();
        assert_eq!(observed.recv_timeout(Duration::from_secs(1)).unwrap(), 64);
        assert_eq!(observed.recv_timeout(Duration::from_secs(1)).unwrap(), 0);
        // This send must complete while the previous response's ZLP is still
        // waiting for the host. The OUT loop can then accept another command.
        assert!(!reboot.load(Ordering::Acquire));
        sender
            .try_send(CcidReply {
                bytes: vec![0; 12],
                reboot: None,
            })
            .unwrap();
        release.send(()).unwrap();
        assert_eq!(observed.recv_timeout(Duration::from_secs(1)).unwrap(), 12);
        drop(sender);
        writer.join().unwrap().unwrap();
        assert!(reboot.load(Ordering::Acquire));
    }

    #[test]
    fn cancelled_ccid_write_does_not_acknowledge_reboot() {
        struct Cancelled;
        impl Write for Cancelled {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(108))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (sender, replies) = mpsc::sync_channel(1);
        let reboot = Arc::new(AtomicBool::new(false));
        queue_ccid_reply(&sender, vec![0; 12], Some(reboot.clone())).unwrap();
        drop(sender);
        serve_ccid_replies(Cancelled, replies).unwrap();
        assert!(!reboot.load(Ordering::Acquire));
    }

    #[test]
    fn ccid_bulk_responses_terminate_every_full_packet_message() {
        #[derive(Default)]
        struct Transfers(Vec<usize>);
        impl Write for Transfers {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.push(bytes.len());
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for length in [12, 63, 64, 65, 128, 192, 3071, 3072] {
            let mut transfers = Transfers::default();
            write_ccid_transfer(&mut transfers, &vec![0; length]).unwrap();
            let expected =
                if length.is_multiple_of(crate::usb_identity::CCID_BULK_PACKET_SIZE as usize) {
                    vec![length, 0]
                } else {
                    vec![length]
                };
            assert_eq!(transfers.0, expected);
        }
        let mut hid = Transfers::default();
        write_transfer(&mut hid, &[0; 64]).unwrap();
        assert_eq!(hid.0, vec![64]);
    }

    #[test]
    fn fido_operations_are_exclusive_across_transports() {
        let operations = FidoOperationCoordinator::default();
        let hid = operations.try_begin().unwrap().unwrap();
        assert!(operations.try_begin().unwrap().is_none());

        drop(hid);
        assert!(operations.try_begin().unwrap().is_some());
    }
}
