//! Real worker process tests; no USB kernel gadget or mock protocol device.
#![cfg(unix)]

use std::{
    process::Command,
    time::{Duration, Instant},
};
use usb_gadget_harness::{Harness, Kind, Resource, TestDirectory, UsbBusEvent};

const TEST_PERSISTENCE: &str = "VIRTUAL_YUBIKEY_TEST_PERSISTENCE";
const HID_KEEPALIVE: u8 = 0x3b;
const HID_OUT: u8 = 0x03;
const HID_IN: u8 = 0x83;
const CCID_OUT: u8 = 0x01;
const CCID_IN: u8 = 0x81;

fn launch(directory: &TestDirectory) -> Harness {
    let mut command = Command::new(env!("CARGO_BIN_EXE_virtual-yubikey-worker"));
    command.args(["--serial", "12345678"]);
    // Exercise the shipped default unless the test run selects immediate writes.
    if let Some(mode) = std::env::var_os(TEST_PERSISTENCE) {
        command.arg("--persistence").arg(mode);
    }
    Harness::spawn(
        &mut command,
        directory,
        &[
            Resource::Sink("display-spi"),
            Resource::Sink("display-control"),
            Resource::DigitalInput("touch-button"),
            Resource::DigitalInput("reconnect-button"),
        ],
    )
    .unwrap()
}
fn ready(directory: &TestDirectory) -> Harness {
    let mut worker = launch(directory);
    let personality = worker.configure().unwrap();
    assert_eq!(
        &personality.device_descriptor[8..12],
        &[0x50, 0x10, 0x06, 0x04]
    );
    worker.activate().unwrap();
    barrier(&mut worker);
    assert_eq!(
        worker.endpoint(0x82).unwrap().receive().unwrap(),
        [0x50, 0x03]
    );
    worker
}
fn barrier(worker: &mut Harness) {
    assert_eq!(
        worker.control([0xc0, 0xff, 0, 0, 0, 0, 0, 0], &[]).unwrap(),
        [0]
    );
}

fn send_hid(worker: &Harness, channel: u32, command: u8, payload: &[u8]) {
    let mut initial = [0; 64];
    initial[..4].copy_from_slice(&channel.to_be_bytes());
    initial[4] = command | 0x80;
    initial[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    let first = payload.len().min(57);
    initial[7..7 + first].copy_from_slice(&payload[..first]);
    worker.endpoint(HID_OUT).unwrap().send(&initial).unwrap();
    for (sequence, chunk) in payload[first..].chunks(59).enumerate() {
        let mut report = [0; 64];
        report[..4].copy_from_slice(&channel.to_be_bytes());
        report[4] = sequence as u8;
        report[5..5 + chunk.len()].copy_from_slice(chunk);
        worker.endpoint(HID_OUT).unwrap().send(&report).unwrap();
    }
}
fn receive_hid_message(worker: &Harness) -> (u32, u8, Vec<u8>) {
    let first = worker.endpoint(HID_IN).unwrap().receive().unwrap();
    assert_eq!(first.len(), 64);
    let channel = u32::from_be_bytes(first[..4].try_into().unwrap());
    assert_ne!(first[4] & 0x80, 0);
    let length = u16::from_be_bytes([first[5], first[6]]) as usize;
    let mut payload = first[7..7 + length.min(57)].to_vec();
    let mut sequence = 0;
    while payload.len() < length {
        let report = worker.endpoint(HID_IN).unwrap().receive().unwrap();
        assert_eq!(report.len(), 64);
        assert_eq!(&report[..4], &channel.to_be_bytes());
        assert_eq!(report[4], sequence);
        let count = (length - payload.len()).min(59);
        payload.extend_from_slice(&report[5..5 + count]);
        sequence += 1;
    }
    (channel, first[4] & 0x7f, payload)
}
fn receive_hid(worker: &Harness, channel: u32, command: u8) -> Vec<u8> {
    let (sender, kind, payload) = receive_hid_message(worker);
    assert_eq!((sender, kind), (channel, command));
    payload
}
fn hid(worker: &Harness, channel: u32, command: u8, payload: &[u8]) -> Vec<u8> {
    send_hid(worker, channel, command, payload);
    receive_hid(worker, channel, command)
}
fn init(worker: &Harness) -> u32 {
    let nonce = *b"harness1";
    let reply = hid(worker, u32::MAX, 6, &nonce);
    assert_eq!(reply.len(), 17);
    assert_eq!(&reply[..8], &nonce);
    let channel = u32::from_be_bytes(reply[8..12].try_into().unwrap());
    assert_ne!(channel, 0);
    assert_ne!(channel, u32::MAX);
    channel
}
fn ccid_request(kind: u8, sequence: u8, payload: &[u8]) -> Vec<u8> {
    let mut request = vec![kind];
    request.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    request.extend_from_slice(&[0, sequence, 0, 0, 0]);
    request.extend_from_slice(payload);
    request
}
fn send_ccid(worker: &Harness, kind: u8, seq: u8, payload: &[u8]) {
    worker
        .endpoint(CCID_OUT)
        .unwrap()
        .send(&ccid_request(kind, seq, payload))
        .unwrap();
}

fn ccid(worker: &Harness, kind: u8, seq: u8, payload: &[u8]) -> Vec<u8> {
    send_ccid(worker, kind, seq, payload);
    receive_ccid(worker, seq)
}

fn receive_ccid_frame(worker: &Harness, sequence: u8, deadline: Option<Instant>) -> Vec<u8> {
    loop {
        let response = worker.endpoint(CCID_IN).unwrap().receive().unwrap();
        if let Some(deadline) = deadline {
            assert!(Instant::now() < deadline, "{}", worker.logs());
        }
        if response.is_empty() {
            continue;
        }
        assert!(response.len() >= 10);
        assert_eq!(response[6], sequence);
        assert_eq!(
            u32::from_le_bytes(response[1..5].try_into().unwrap()) as usize,
            response.len() - 10
        );
        if response[7] & 0xc0 != 0x80 {
            return response;
        }
    }
}

fn receive_ccid(worker: &Harness, sequence: u8) -> Vec<u8> {
    let response = receive_ccid_frame(worker, sequence, None);
    assert_eq!(response[7] & 0xc0, 0);
    response
}

fn u2f_apdu(instruction: u8, p1: u8, data: &[u8]) -> Vec<u8> {
    let mut apdu = vec![0, instruction, p1, 0, 0];
    apdu.extend_from_slice(&(data.len() as u16).to_be_bytes());
    apdu.extend_from_slice(data);
    apdu
}

#[test]
fn real_worker_routes_hid_ccid_control_and_bus_lifecycle() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    let report = worker
        .control([0x81, 6, 0, 0x22, 0, 0, 34, 0], &[])
        .unwrap();
    assert_eq!(report.len(), 35);
    assert_eq!(&report[..5], &[2, 6, 0xd0, 0xf1, 9]);
    assert_eq!(
        worker.control([0x21, 0x0a, 0, 0, 0, 0, 0, 0], &[]).unwrap(),
        [1]
    );
    let channel = init(&worker);
    let payload: Vec<_> = (0..200).map(|index| index as u8).collect();
    assert_eq!(hid(&worker, channel, 1, &payload), payload);
    let version = hid(&worker, channel, 3, &[0, 3, 0, 0, 0]);
    assert_eq!(version, b"U2F_V2\x90\x00");
    let info = hid(&worker, channel, 0x10, &[4]);
    assert_eq!(info[0], 0); // CTAP GetInfo.
    // CBOR key 0x0e and unsigned firmwareVersion 0x050800.
    assert!(
        info.windows(6)
            .any(|bytes| bytes == [0x0e, 0x1a, 0, 5, 8, 0])
    );
    let atr = ccid(&worker, 0x62, 1, &[]);
    assert_eq!(atr[0], 0x80);
    assert_eq!(atr[10], 0x3b);
    let aid = virtual_yubikey_core::MANAGEMENT_AID;
    let mut select = vec![0, 0xa4, 4, 0, aid.len() as u8];
    select.extend_from_slice(&aid);
    select.push(0);
    let request = ccid_request(0x6f, 2, &select);
    // Transfer boundaries do not need to coincide with CCID message boundaries.
    for fragment in request.chunks(5) {
        worker.endpoint(CCID_OUT).unwrap().send(fragment).unwrap();
    }
    assert_eq!(
        &receive_ccid(&worker, 2)[10..],
        b"Virtual mgr - FW version 5.8.0\x90\x00"
    );
    worker.bus_event(UsbBusEvent::Suspend).unwrap();
    worker.bus_event(UsbBusEvent::Resume).unwrap();
    barrier(&mut worker);
    assert_eq!(hid(&worker, channel, 1, b"resume"), b"resume");
    worker.bus_event(UsbBusEvent::Disable).unwrap();
    barrier(&mut worker);
    worker.bus_event(UsbBusEvent::Enable).unwrap();
    barrier(&mut worker);
    assert_eq!(worker.endpoint(0x82).unwrap().receive().unwrap(), [0x50, 3]);
    assert_eq!(hid(&worker, channel, 1, b"enabled again"), b"enabled again");
    worker.shutdown().unwrap();
}

#[test]
fn hid_recovers_when_a_fragmented_request_is_abandoned() {
    let directory = TestDirectory::new().unwrap();
    let worker = ready(&directory);
    let a = init(&worker);
    let b = init(&worker);
    let mut fragment = [0; 64];
    fragment[..4].copy_from_slice(&a.to_be_bytes());
    fragment[4] = 0x81;
    fragment[6] = 100;
    worker.endpoint(HID_OUT).unwrap().send(&fragment).unwrap();
    send_hid(&worker, b, 1, b"busy");
    assert_eq!(receive_hid(&worker, b, 0x3f), [6]);
    // No more OUT traffic is needed to expire the partial message.
    assert_eq!(receive_hid(&worker, a, 0x3f), [5]);
    assert_eq!(hid(&worker, b, 1, b"ready"), b"ready");
    worker.shutdown().unwrap();
}

#[test]
fn hid_wait_arbitrates_cancel_and_resynchronization() {
    let directory = TestDirectory::new().unwrap();
    let worker = ready(&directory);
    let a = init(&worker);
    let b = init(&worker);
    let after_keepalives = |channel, command| {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let (sender, kind, payload) = receive_hid_message(&worker);
            assert!(Instant::now() < deadline, "{}", worker.logs());
            if kind != HID_KEEPALIVE {
                assert_eq!((sender, kind), (channel, command));
                return payload;
            }
            assert_eq!(sender, a);
            assert_eq!(payload, [2]);
        }
    };
    send_hid(&worker, a, 0x10, &[0x0b]);
    assert_eq!(receive_hid(&worker, a, HID_KEEPALIVE), [2]);
    send_hid(&worker, b, 1, b"busy");
    assert_eq!(after_keepalives(b, 0x3f), [6]);
    // Neither an unrelated nor a malformed CANCEL interrupts the command.
    send_hid(&worker, b, 0x11, &[]);
    let short_cancel = [&a.to_be_bytes()[..], &[0x91, 0, 0]].concat();
    worker
        .endpoint(HID_OUT)
        .unwrap()
        .send(&short_cancel)
        .unwrap();
    send_hid(&worker, a, 0x11, &[1]);
    send_hid(&worker, b, 1, b"still busy");
    assert_eq!(after_keepalives(b, 0x3f), [6]);
    send_hid(&worker, a, 0x11, &[]);
    assert_eq!(after_keepalives(a, 0x10), [0x2d]);
    send_hid(&worker, a, 0x10, &[0x0b]);
    assert_eq!(receive_hid(&worker, a, HID_KEEPALIVE), [2]);
    send_hid(&worker, a, 6, b"newnonce");
    let reply = after_keepalives(a, 6);
    assert_eq!(&reply[..8], b"newnonce");
    assert_eq!(&reply[8..12], &a.to_be_bytes());
    assert!(!directory.runtime().join("touch.sock").exists());
    assert_eq!(hid(&worker, b, 1, b"ready"), b"ready");
    worker.shutdown().unwrap();
}

#[test]
fn touch_is_required_and_registered_handles_survive_process_restart() {
    let directory = TestDirectory::new().unwrap();
    let worker = ready(&directory);
    let channel = init(&worker);
    let data = [0x42; 64];
    let register = u2f_apdu(1, 0, &data);
    assert_eq!(hid(&worker, channel, 3, &register), [0x69, 0x85]);
    worker.set_input("touch-button", true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let registered = loop {
        let response = hid(&worker, channel, 3, &register);
        if response != [0x69, 0x85] {
            break response;
        }
        assert!(
            Instant::now() < deadline,
            "worker did not observe explicit touch"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(&registered[registered.len() - 2..], &[0x90, 0]);
    assert_eq!(registered[0], 5);
    let length = registered[66] as usize;
    let handle = registered[67..67 + length].to_vec();
    worker.set_input("touch-button", false).unwrap();
    worker.shutdown().unwrap();
    let worker = ready(&directory);
    let channel = init(&worker);
    let mut authenticate = data.to_vec();
    authenticate.push(handle.len() as u8);
    authenticate.extend_from_slice(&handle);
    // Check-only recognizes the persisted wrapping key and still demands UP.
    assert_eq!(
        hid(&worker, channel, 3, &u2f_apdu(2, 7, &authenticate)),
        [0x69, 0x85]
    );
    assert_eq!(hid(&worker, channel, 3, &register), [0x69, 0x85]);
    worker.shutdown().unwrap();
}

fn request_eject(worker: &mut Harness) -> u32 {
    worker.set_input("reconnect-button", true).unwrap();
    let absent = worker.receive().unwrap();
    assert_eq!(absent.kind, Kind::Configure);
    assert!(absent.body.is_empty());
    assert_eq!(absent.generation, worker.generation());
    absent.request_id
}

fn eject(worker: &mut Harness) {
    let request = request_eject(worker);
    worker.quiesce(request).unwrap();
}

fn reinsert(worker: &mut Harness) {
    worker.set_input("reconnect-button", false).unwrap();
    worker.configure().unwrap();
    worker.activate().unwrap();
    barrier(worker);
    assert_eq!(worker.endpoint(0x82).unwrap().receive().unwrap(), [0x50, 3]);
}

#[test]
fn openpgp_updates_reach_disk_on_eject_and_survive_restart() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    let path = directory.state().join("openpgp-12345678.cbor");
    let original = std::fs::read(&path).unwrap();
    ccid(&worker, 0x62, 1, &[]);
    select_applet(&worker, 2, &virtual_yubikey_core::OPENPGP_AID);
    let admin = [&[0, 0x20, 0, 0x83, 8][..], b"12345678"].concat();
    assert!(ccid(&worker, 0x6f, 3, &admin).ends_with(&[0x90, 0]));
    let write = [0, 0xda, 0x5f, 0x2d, 2, b's', b'v'];
    assert!(ccid(&worker, 0x6f, 4, &write).ends_with(&[0x90, 0]));
    if std::env::var(TEST_PERSISTENCE).as_deref() == Ok("immediate") {
        assert_ne!(std::fs::read(&path).unwrap(), original);
    }
    eject(&mut worker);
    assert_ne!(std::fs::read(&path).unwrap(), original);
    assert!(worker.terminate().unwrap().success());
    drop(worker);
    let worker = ready(&directory);
    ccid(&worker, 0x62, 1, &[]);
    select_applet(&worker, 2, &virtual_yubikey_core::OPENPGP_AID);
    let template = ccid(&worker, 0x6f, 3, &[0, 0xca, 0, 0x65, 0]);
    assert!(template.ends_with(&[0x90, 0]));
    assert!(
        template[10..]
            .windows(5)
            .any(|field| field == [0x5f, 0x2d, 2, b's', b'v'])
    );
    worker.shutdown().unwrap();
}

#[test]
fn ejected_worker_honors_sigterm() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    eject(&mut worker);
    assert!(worker.terminate().unwrap().success());
}

#[test]
fn reinserted_ccid_starts_inactive() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    assert_eq!(ccid(&worker, 0x62, 1, &[])[7], 0);
    eject(&mut worker);
    reinsert(&mut worker);
    assert_eq!(ccid(&worker, 0x65, 2, &[])[7], 1);
    worker.shutdown().unwrap();
}

#[test]
fn reinserted_ccid_discards_partial_frames() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    // Coalesce a complete command and half a header so the first reply
    // proves the worker received the fragment before we eject it.
    let mut packet = ccid_request(0x65, 1, &[]);
    packet.extend_from_slice(&ccid_request(0x65, 2, &[])[..5]);
    worker.endpoint(CCID_OUT).unwrap().send(&packet).unwrap();
    receive_ccid(&worker, 1);
    eject(&mut worker);
    reinsert(&mut worker);
    assert_eq!(
        &ccid(&worker, 0x62, 3, &[])[10..],
        virtual_yubikey_core::ATR
    );
    worker.shutdown().unwrap();
}

#[test]
fn ejection_services_pending_bus_and_control_records_until_quiesce() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    let request = request_eject(&mut worker);
    // Records sent before the supervisor saw Configure still belong to this generation.
    worker.bus_event(UsbBusEvent::Suspend).unwrap();
    barrier(&mut worker);
    worker.quiesce(request).unwrap();
    reinsert(&mut worker);
    worker.shutdown().unwrap();
}

#[test]
fn releasing_key3_before_quiesce_does_not_strand_the_worker() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    let request = request_eject(&mut worker);
    worker.set_input("reconnect-button", false).unwrap();
    worker.quiesce(request).unwrap();
    worker.configure().unwrap();
    assert_eq!(worker.generation(), 2);
    worker.activate().unwrap();
    barrier(&mut worker);
    worker.shutdown().unwrap();
}

#[test]
fn real_reconnect_input_ejects_and_creates_a_fresh_generation() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    eject(&mut worker);
    reinsert(&mut worker);
    assert_eq!(worker.generation(), 2);
    let channel = init(&worker);
    assert_eq!(hid(&worker, channel, 1, b"reinserted"), b"reinserted");
    worker.shutdown().unwrap();
}

#[test]
fn configuration_rejection_exits_the_real_worker() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = launch(&directory);
    let configuration = worker.receive().unwrap();
    assert_eq!(configuration.kind, Kind::Configure);
    worker
        .send(
            &usb_gadget_harness::Record::new(
                Kind::ConfigurationRejected,
                0,
                configuration.request_id,
                b"test rejection".to_vec(),
            ),
            &[],
        )
        .unwrap();
    assert!(!worker.wait_for_exit().unwrap().success());
    assert!(worker.logs().contains("test rejection"));
}

fn select_applet(worker: &Harness, seq: u8, aid: &[u8]) {
    let select = [vec![0, 0xa4, 4, 0, aid.len() as u8], aid.to_vec()].concat();
    assert!(ccid(worker, 0x6f, seq, &select).ends_with(&[0x90, 0]));
}

fn replace_usb(worker: &mut Harness, pid: u16) {
    let old = worker.generation();
    let replacement = worker.receive().unwrap();
    assert_eq!(replacement.kind, Kind::Configure);
    assert_eq!(replacement.generation, old);
    assert!(!replacement.body.is_empty());
    worker.quiesce(replacement.request_id).unwrap();
    let personality = worker.accept_configuration(replacement).unwrap();
    assert_eq!(worker.generation(), old + 1);
    assert_eq!(personality.device_descriptor[10..12], pid.to_le_bytes());
    let config = &personality.configuration_descriptor;
    assert_eq!(config[4], if pid == 0x0406 { 2 } else { 1 });
    assert_eq!(config[11], 0);
    let fido = pid & 2 != 0;
    let card = pid & 4 != 0;
    for address in [HID_OUT, HID_IN] {
        assert_eq!(worker.endpoint(address).is_ok(), fido);
    }
    for address in [CCID_OUT, CCID_IN, 0x82] {
        assert_eq!(worker.endpoint(address).is_ok(), card);
    }
    worker.activate().unwrap();
    let hid_report = worker
        .control([0x81, 6, 0, 0x22, 0, 0, 34, 0], &[])
        .unwrap();
    assert_eq!(hid_report.len(), if fido { 35 } else { 1 });
    let clocks = worker
        .control([0xa1, 2, 0, 0, u8::from(fido), 0, 4, 0], &[])
        .unwrap();
    if card {
        assert_eq!(clocks, [2, 0xa0, 0x0f, 0, 0]);
        assert_eq!(worker.endpoint(0x82).unwrap().receive().unwrap(), [0x50, 3]);
    } else {
        assert_eq!(clocks, [0]);
    }
}

#[test]
fn management_reboot_switches_between_composite_card_and_hid() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    ccid(&worker, 0x62, 1, &[]);
    select_applet(&worker, 2, &virtual_yubikey_core::MANAGEMENT_AID);
    // Disable both FIDO protocols. The response must precede detachment.
    let card_only = [0, 0x1c, 0, 0, 7, 6, 0x0c, 0, 3, 2, 1, 0x3c];
    assert_eq!(&ccid(&worker, 0x6f, 3, &card_only)[10..], [0x90, 0]);
    replace_usb(&mut worker, 0x0404);
    ccid(&worker, 0x62, 1, &[]);
    select_applet(&worker, 2, &virtual_yubikey_core::MANAGEMENT_AID);
    let info = ccid(&worker, 0x6f, 3, &[0, 0x1d, 0, 0, 0]);
    assert!(info.windows(4).any(|v| v == [3, 2, 1, 0x3c]));
    // Turn off the last card application and leave only FIDO2.
    let hid_only = [0, 0x1c, 0, 0, 7, 6, 3, 2, 2, 4, 0x0c, 0];
    assert_eq!(&ccid(&worker, 0x6f, 4, &hid_only)[10..], [0x90, 0]);
    replace_usb(&mut worker, 0x0402);
    let channel = init(&worker);
    assert_eq!(hid(&worker, channel, 0x10, &[4])[0], 0);
    assert!(
        hid(&worker, channel, 0x42, &[0])
            .windows(4)
            .any(|v| v == [3, 2, 2, 4])
    );
    worker.shutdown().unwrap();

    // The first configuration after restart must reflect the saved mask.
    let mut worker = launch(&directory);
    assert_eq!(
        worker.configure().unwrap().device_descriptor[10..12],
        [2, 4]
    );
    worker.activate().unwrap();
    barrier(&mut worker);
    assert!(hid(&worker, init(&worker), 0x43, &[6, 3, 2, 3, 0x3e, 0x0c, 0]).is_empty());
    replace_usb(&mut worker, 0x0406);
    let info = hid(&worker, init(&worker), 0x42, &[0]);
    ccid(&worker, 0x62, 1, &[]);
    select_applet(&worker, 2, &virtual_yubikey_core::MANAGEMENT_AID);
    let response = ccid(&worker, 0x6f, 3, &[0, 0x1d, 0, 0, 0]);
    assert_eq!(&response[10..response.len() - 2], info);
    worker.shutdown().unwrap();
}

#[test]
fn rejected_replacement_keeps_old_controls_until_manual_reinsertion() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    let channel = init(&worker);
    assert!(hid(&worker, channel, 0x43, &[6, 3, 2, 0, 0x24, 12, 0]).is_empty());
    let pending = worker.receive().unwrap();
    assert_eq!(pending.kind, Kind::Configure);
    let report = [0x81, 6, 0, 0x22, 0, 0, 34, 0];
    assert_eq!(worker.control(report, &[]).unwrap().len(), 35);
    worker
        .send(
            &usb_gadget_harness::Record::new(
                Kind::ConfigurationRejected,
                worker.generation(),
                pending.request_id,
                b"test rejection".to_vec(),
            ),
            &[],
        )
        .unwrap();
    assert_eq!(worker.control(report, &[]).unwrap().len(), 35);
    assert_eq!(hid(&worker, channel, 1, b"active"), b"active");
    eject(&mut worker);
    reinsert(&mut worker);
    assert!(worker.endpoint(HID_IN).is_err());
    assert_eq!(worker.control(report, &[]).unwrap(), [0]);
    ccid(&worker, 0x62, 1, &[]);
    select_applet(&worker, 2, &virtual_yubikey_core::MANAGEMENT_AID);
    worker.shutdown().unwrap();
}

#[test]
fn only_accepted_reboot_requests_replace_the_live_layout() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    ccid(&worker, 0x62, 1, &[]);
    select_applet(&worker, 2, &virtual_yubikey_core::MANAGEMENT_AID);
    // Duplicate reboot tags reject the whole transaction.
    assert_eq!(
        &ccid(&worker, 0x6f, 3, &[0, 0x1c, 0, 0, 5, 4, 12, 0, 12, 0])[10..],
        [0x6a, 0x80]
    );
    let channel = init(&worker);
    // Disable both groups without a reboot, retaining a live HID handle.
    assert!(hid(&worker, channel, 0x43, &[4, 3, 2, 0, 0]).is_empty());
    std::thread::sleep(Duration::from_millis(350));
    barrier(&mut worker);
    assert_eq!(hid(&worker, channel, 1, b"live"), b"live");
    // A reboot alone has no persistent mutation. Keep a CCID recovery path.
    assert!(hid(&worker, channel, 0x43, &[2, 12, 0]).is_empty());
    replace_usb(&mut worker, 0x0404);
    ccid(&worker, 0x62, 1, &[]);
    select_applet(&worker, 2, &virtual_yubikey_core::MANAGEMENT_AID);
    assert_eq!(
        &ccid(&worker, 0x6f, 3, &[0, 0x1c, 0, 0, 3, 2, 12, 0])[10..],
        [0x90, 0]
    );
    replace_usb(&mut worker, 0x0404);
    worker.shutdown().unwrap();
}

#[test]
fn nfc_configuration_is_shared_but_restriction_ends_at_usb_reinsertion() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    let channel = init(&worker);
    let write = [11, 0x0e, 2, 0, 0x10, 0x17, 1, 1, 6, 2, 0, 10];
    assert!(hid(&worker, channel, 0x43, &write).is_empty());
    let info = hid(&worker, channel, 0x42, &[0]);
    assert!(info.ends_with(&[0x0e, 2, 0, 0x10, 0x17, 1, 1]));
    assert!(info.windows(4).any(|v| v == [6, 2, 0, 10]));
    ccid(&worker, 0x62, 1, &[]);
    select_applet(&worker, 2, &virtual_yubikey_core::MANAGEMENT_AID);
    let response = ccid(&worker, 0x6f, 3, &[0, 0x1d, 0, 0, 0]);
    assert_eq!(&response[10..response.len() - 2], info);
    assert!(hid(&worker, channel, 0x43, &[2, 12, 0]).is_empty());
    replace_usb(&mut worker, 0x0406);
    assert_eq!(hid(&worker, init(&worker), 0x42, &[0]), info);
    eject(&mut worker);
    reinsert(&mut worker);
    let mut expected = info;
    *expected.last_mut().unwrap() = 0;
    assert_eq!(hid(&worker, init(&worker), 0x42, &[0]), expected);
    worker.shutdown().unwrap();
    let worker = ready(&directory);
    assert_eq!(hid(&worker, init(&worker), 0x42, &[0]), expected);
    worker.shutdown().unwrap();
}

fn wait_for_prompt(worker: &Harness, directory: &TestDirectory) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !directory.runtime().join("touch.sock").exists() {
        assert!(Instant::now() < deadline, "{}", worker.logs());
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn abort_control(worker: &mut Harness, sequence: u8) {
    assert_eq!(
        worker
            .control([0x21, 1, 0, sequence, 1, 0, 0, 0], &[])
            .unwrap(),
        [1]
    );
}

fn aborted(worker: &Harness, kind: u8, sequence: u8) {
    let deadline = Instant::now() + Duration::from_secs(2);
    assert_eq!(
        receive_ccid_frame(worker, sequence, Some(deadline)),
        [kind, 0, 0, 0, 0, 0, sequence, 0x40, 0xff, 0]
    );
}

#[test]
fn ccid_abort_interrupts_fido_and_requires_the_matching_bulk_command() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    ccid(&worker, 0x62, 1, &[]);
    select_applet(&worker, 2, &virtual_yubikey_core::FIDO2_AID);
    let selection = [0x80, 0x10, 0, 0, 1, 0x0b];
    send_ccid(&worker, 0x6f, 3, &selection);
    wait_for_prompt(&worker, &directory);
    for bad in [[0x21, 1, 1, 9, 1, 0, 0, 0], [0x21, 1, 0, 9, 0, 0, 0, 0]] {
        assert_eq!(worker.control(bad, &[]).unwrap(), [0]);
    }
    // The abort pair uses its own sequence, independent of the interrupted APDU.
    abort_control(&mut worker, 9);
    aborted(&worker, 0x80, 3);
    assert!(!directory.runtime().join("touch.sock").exists());
    for (kind, seq) in [(0x72, 8), (0x65, 4)] {
        send_ccid(&worker, kind, seq, &[]);
        aborted(&worker, 0x81, seq);
    }
    assert_eq!(
        ccid(&worker, 0x72, 9, &[]),
        [0x81, 0, 0, 0, 0, 0, 9, 0, 0, 0]
    );
    assert_eq!(ccid(&worker, 0x6f, 10, &[0x80, 0x10, 0, 0, 1, 4])[10], 0);
    assert_eq!(hid(&worker, init(&worker), 0x10, &[4])[0], 0);
    abort_control(&mut worker, 11);
    eject(&mut worker);
    reinsert(&mut worker);
    assert_eq!(ccid(&worker, 0x65, 12, &[])[7], 1);
    worker.shutdown().unwrap();
}

const CALCULATE_HOTP: &[u8] = &[0, 0xa2, 0, 1, 5, 0x71, 1, b't', 0x74, 0];

fn put_touch_hotp(worker: &Harness, seq: u8) {
    let put = [
        &[0, 1, 0, 0, 29, 0x71, 1, b't', 0x73, 22, 0x11, 6][..],
        b"12345678901234567890",
        &[0x78, 2],
    ]
    .concat();
    assert!(ccid(worker, 0x6f, seq, &put).ends_with(&[0x90, 0]));
}

#[test]
fn ccid_abort_leaves_touch_protected_hotp_unconsumed() {
    let directory = TestDirectory::new().unwrap();
    let mut worker = ready(&directory);
    ccid(&worker, 0x62, 1, &[]);
    select_applet(&worker, 2, &virtual_yubikey_core::OATH_AID);
    put_touch_hotp(&worker, 3);
    send_ccid(&worker, 0x6f, 4, CALCULATE_HOTP);
    wait_for_prompt(&worker, &directory);
    abort_control(&mut worker, 5);
    send_ccid(&worker, 0x72, 5, &[]);
    aborted(&worker, 0x80, 4);
    assert_eq!(receive_ccid(&worker, 5)[0], 0x81);
    send_ccid(&worker, 0x6f, 6, CALCULATE_HOTP);
    wait_for_prompt(&worker, &directory);
    worker.set_input("touch-button", true).unwrap();
    assert_eq!(
        &receive_ccid(&worker, 6)[10..],
        &[0x76, 5, 6, 0x4c, 0x93, 0xcf, 0x18, 0x90, 0]
    );
    worker.shutdown().unwrap();
}

#[test]
fn touch_eject_distinguishes_idle_button_from_applet_presence_and_times_out() {
    let directory = TestDirectory::new().unwrap();
    let worker = ready(&directory);
    let channel = init(&worker);
    let slot = worker.endpoint(0x82).unwrap();
    let press = || {
        worker.set_input("touch-button", true).unwrap();
        worker.set_input("touch-button", false).unwrap();
    };
    // Enabling touch-eject while FIDO is enabled leaves the card inserted.
    assert!(hid(&worker, channel, 0x43, &[3, 8, 1, 0x80]).is_empty());
    assert_eq!(ccid(&worker, 0x62, 1, &[])[7], 0);
    select_applet(&worker, 2, &virtual_yubikey_core::MANAGEMENT_AID);
    // Only OATH and the administrative path remain accessible.
    assert!(ccid(&worker, 0x6f, 3, &[0, 0x1c, 0, 0, 5, 4, 3, 2, 0, 0x20]).ends_with(&[0x90, 0]));
    assert_eq!(slot.receive().unwrap(), [0x50, 2]);
    assert_eq!(ccid(&worker, 0x65, 4, &[])[7], 2);
    send_ccid(&worker, 0x62, 5, &[]);
    assert_eq!(receive_ccid_frame(&worker, 5, None)[7], 0x42);
    press();
    assert_eq!(slot.receive().unwrap(), [0x50, 3]);
    assert_eq!(ccid(&worker, 0x65, 6, &[])[7], 1);
    ccid(&worker, 0x62, 7, &[]);
    select_applet(&worker, 8, &virtual_yubikey_core::OATH_AID);
    put_touch_hotp(&worker, 9);
    send_ccid(&worker, 0x6f, 10, CALCULATE_HOTP);
    wait_for_prompt(&worker, &directory);
    press();
    assert!(receive_ccid(&worker, 10).ends_with(&[0x90, 0]));
    assert_eq!(ccid(&worker, 0x65, 11, &[])[7], 0);
    press();
    assert_eq!(slot.receive().unwrap(), [0x50, 2]);
    assert!(hid(&worker, channel, 0x43, &[4, 6, 2, 0, 1]).is_empty());
    press();
    assert_eq!(slot.receive().unwrap(), [0x50, 3]);
    let started = Instant::now();
    assert_eq!(slot.receive().unwrap(), [0x50, 2]);
    assert!(started.elapsed() >= Duration::from_millis(800));
    assert!(hid(&worker, channel, 0x43, &[3, 8, 1, 0]).is_empty());
    assert_eq!(slot.receive().unwrap(), [0x50, 3]);
    worker.shutdown().unwrap();
}
