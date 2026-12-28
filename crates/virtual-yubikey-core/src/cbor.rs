//! Common CBOR writer for versioned applet state. Each applet owns its schema.
use minicbor::Encoder;

pub(crate) type EncodeError = minicbor::encode::Error<std::convert::Infallible>;

pub(crate) struct StateError(&'static str);

impl From<EncodeError> for StateError {
    fn from(_: EncodeError) -> Self {
        Self("cannot encode persistent CBOR state")
    }
}

impl From<&'static str> for StateError {
    fn from(message: &'static str) -> Self {
        Self(message)
    }
}

pub(crate) fn encode_state(
    write: impl FnOnce(&mut Encoder<Vec<u8>>) -> Result<(), StateError>,
) -> Result<Vec<u8>, &'static str> {
    let mut encoder = Encoder::new(Vec::new());
    write(&mut encoder).map_err(|err| err.0)?;
    Ok(encoder.into_writer())
}
