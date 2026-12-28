//! Definite lengths shared by applets with different tag formats.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum LengthEncoding {
    Ber,
    Minimal,
}

impl LengthEncoding {
    pub(crate) fn read(self, input: &[u8]) -> Option<(usize, &[u8])> {
        match input {
            [n @ 0..=127, rest @ ..] => Some((usize::from(*n), rest)),
            [0x81, n, rest @ ..] if self == Self::Ber || *n >= 128 => Some((usize::from(*n), rest)),
            [0x82, hi, lo, rest @ ..] if self == Self::Ber || *hi != 0 => {
                Some((usize::from(u16::from_be_bytes([*hi, *lo])), rest))
            }
            _ => None,
        }
    }

    pub(crate) fn split_value(self, input: &[u8]) -> Option<(&[u8], &[u8])> {
        let (length, rest) = self.read(input)?;
        rest.split_at_checked(length)
    }
}

pub(crate) fn push_value(output: &mut Vec<u8>, value: &[u8]) {
    match value.len() {
        n @ 0..=127 => output.push(n as u8),
        n @ 128..=255 => output.extend([0x81, n as u8]),
        n => {
            output.push(0x82);
            output.extend((n as u16).to_be_bytes());
        }
    }
    output.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::{LengthEncoding::*, push_value};

    #[test]
    fn lengths_round_trip_with_minimal_encoding() {
        for size in [0, 127, 128, 255, 256, 65535] {
            let value = vec![42; size];
            let mut encoded = Vec::new();
            push_value(&mut encoded, &value);
            assert_eq!(
                Minimal.split_value(&encoded),
                Some((value.as_slice(), &[][..]))
            );
            assert!(Ber.split_value(&encoded[..encoded.len() - 1]).is_none());
        }
    }

    #[test]
    fn only_ber_accepts_padded_lengths() {
        for padded in [&[0x81, 1, 42][..], &[0x82, 0, 1, 42]] {
            assert_eq!(Ber.split_value(padded), Some((&[42][..], &[][..])));
            assert!(Minimal.split_value(padded).is_none());
        }
        for invalid in [&[][..], &[0x80], &[0x81], &[0x82, 1], &[0x83, 0, 0, 0]] {
            assert!(Ber.read(invalid).is_none());
        }
    }
}
