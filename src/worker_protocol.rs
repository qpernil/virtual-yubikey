//! Adapt the shared supervisor channel to worker I/O files.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use usb_gadget_worker::control::{self, WorkerEndpoint};
pub(crate) use usb_gadget_worker::control::{Kind, RUNTIME_DIRECTORY_ENV, STATE_DIRECTORY_ENV};
use usb_gadget_worker_io::File;

pub(crate) struct Record {
    pub(crate) kind: Kind,
    pub(crate) generation: u32,
    pub(crate) request_id: u32,
    pub(crate) body: Vec<u8>,
    pub(crate) files: Vec<File>,
}

impl Record {
    pub(crate) fn new(kind: Kind, generation: u32, request_id: u32, body: Vec<u8>) -> Self {
        Self {
            kind,
            generation,
            request_id,
            body,
            files: Vec::new(),
        }
    }
}

pub(crate) struct Channel<'descriptor> {
    descriptor: WorkerEndpoint<'descriptor>,
}

impl Channel<'static> {
    pub(crate) fn from_fixed_descriptor() -> Self {
        Self {
            descriptor: WorkerEndpoint::Inherited,
        }
    }
}

impl Channel<'_> {
    pub(crate) fn as_raw_fd(&self) -> i32 {
        self.descriptor.as_raw_fd()
    }

    pub(crate) fn send(&self, record: &Record) -> io::Result<()> {
        if !record.files.is_empty() {
            return invalid("unexpected outbound worker files");
        }
        let wire = control::Record::new(
            record.kind,
            record.generation,
            record.request_id,
            record.body.clone(),
        );
        control::send(&self.descriptor, &wire, &[] as &[BorrowedFd<'_>])
    }

    pub(crate) fn receive(&self) -> io::Result<Record> {
        let wire = control::receive(&self.descriptor)?;
        if wire.descriptors.len() > 32 {
            return invalid("too many worker descriptors");
        }
        Ok(Record {
            kind: wire.kind,
            generation: wire.generation,
            request_id: wire.request_id,
            body: wire.body,
            files: wire.descriptors.into_iter().map(File::from).collect(),
        })
    }
}

pub(crate) fn validate_initial_resources(record: Record) -> io::Result<Vec<(String, File)>> {
    if record.kind != Kind::InitialResources || record.generation != 0 || record.request_id != 0 {
        return invalid("expected initial worker resources");
    }
    if record.body.len() < 2 {
        return invalid("invalid initial resource-name table");
    }
    let count = u16::from_be_bytes(record.body[..2].try_into().unwrap()) as usize;
    if count != record.files.len() {
        return invalid("initial resource names and descriptors differ");
    }
    let mut offset = 2;
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let length = record
            .body
            .get(offset..offset + 2)
            .ok_or_else(|| data_error("truncated initial resource name"))?;
        offset += 2;
        let length = u16::from_be_bytes(length.try_into().unwrap()) as usize;
        let bytes = record
            .body
            .get(offset..offset + length)
            .ok_or_else(|| data_error("truncated initial resource name"))?;
        offset += length;
        names.push(
            std::str::from_utf8(bytes)
                .map_err(|_| data_error("initial resource name is not UTF-8"))?
                .to_owned(),
        );
    }
    if offset != record.body.len() {
        return invalid("initial resource-name table has trailing data");
    }
    Ok(names.into_iter().zip(record.files).collect())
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

    use std::os::fd::AsFd;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn sends_the_current_twenty_byte_header() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        let channel = Channel {
            descriptor: WorkerEndpoint::Borrowed(sender.as_fd()),
        };
        channel
            .send(&Record::new(Kind::Serving, 7, 9, vec![1, 2]))
            .unwrap();
        let mut packet = [0_u8; 22];
        assert_eq!(receiver.recv(&mut packet).unwrap(), 22);
        assert_eq!(&packet[..8], b"UGSP\x01\x82\0\0");
        assert_eq!(&packet[8..12], &7_u32.to_be_bytes());
        assert_eq!(&packet[12..16], &9_u32.to_be_bytes());
        assert_eq!(&packet[16..20], &2_u32.to_be_bytes());
        assert_eq!(&packet[20..], &[1, 2]);
    }

    #[test]
    fn receives_current_records_and_real_descriptors() {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        let source = File::open("/dev/null").unwrap();
        let record = Record::new(Kind::UsbEndpoints, 4, 11, vec![0, 1, 3, 0, 64]);
        control::send(
            &sender,
            &control::Record::new(
                record.kind,
                record.generation,
                record.request_id,
                record.body,
            ),
            &[source.as_raw_fd()],
        )
        .unwrap();
        let channel = Channel {
            descriptor: WorkerEndpoint::Borrowed(receiver.as_fd()),
        };
        let received = channel.receive().unwrap();
        assert_eq!(received.kind, Kind::UsbEndpoints);
        assert_eq!(received.generation, 4);
        assert_eq!(received.request_id, 11);
        assert_eq!(received.files.len(), 1);
        assert_ne!(received.files[0].as_raw_fd(), source.as_raw_fd());
    }
}
