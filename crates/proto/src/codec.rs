//! Minimal big-endian cursor helpers shared by the encoders/decoders.

use bytes::{Buf, BufMut, BytesMut};

use crate::error::DecodeError;

/// Read-side cursor over a borrowed byte slice.
#[derive(Debug)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn need(&self, n: usize) -> Result<(), DecodeError> {
        if self.buf.len() < n {
            return Err(DecodeError::Truncated {
                needed: n - self.buf.len(),
            });
        }
        Ok(())
    }

    pub(crate) fn u8(&mut self) -> Result<u8, DecodeError> {
        self.need(1)?;
        Ok(self.buf.get_u8())
    }

    pub(crate) fn u16(&mut self) -> Result<u16, DecodeError> {
        self.need(2)?;
        Ok(self.buf.get_u16())
    }

    pub(crate) fn u64(&mut self) -> Result<u64, DecodeError> {
        self.need(8)?;
        Ok(self.buf.get_u64())
    }

    pub(crate) fn array4(&mut self) -> Result<[u8; 4], DecodeError> {
        self.need(4)?;
        let mut out = [0u8; 4];
        self.buf.copy_to_slice(&mut out);
        Ok(out)
    }

    /// Reads a `u8`-length-prefixed UTF-8 string of at most `max` bytes.
    pub(crate) fn short_str(&mut self, max: usize) -> Result<String, DecodeError> {
        let len = usize::from(self.u8()?);
        self.str_body(len, max)
    }

    /// Reads a `u16`-length-prefixed UTF-8 string of at most `max` bytes.
    pub(crate) fn long_str(&mut self, max: usize) -> Result<String, DecodeError> {
        let len = usize::from(self.u16()?);
        self.str_body(len, max)
    }

    fn str_body(&mut self, len: usize, max: usize) -> Result<String, DecodeError> {
        if len > max {
            return Err(DecodeError::TooLong { len, max });
        }
        self.need(len)?;
        let (head, tail) = self.buf.split_at(len);
        self.buf = tail;
        String::from_utf8(head.to_vec()).map_err(|_| DecodeError::InvalidUtf8)
    }

    /// `true` once every byte has been consumed.
    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Fails if any bytes remain.
    pub(crate) fn finish(self) -> Result<(), DecodeError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes(self.buf.len()))
        }
    }
}

/// Writes a `u8`-length-prefixed string. Caller guarantees `s.len() <= 255`.
pub(crate) fn put_short_str(out: &mut BytesMut, s: &str) {
    let bytes = s.as_bytes();
    let len = u8::try_from(bytes.len()).unwrap_or(u8::MAX);
    out.put_u8(len);
    out.put_slice(bytes.get(..usize::from(len)).unwrap_or_default());
}

/// Writes a `u16`-length-prefixed string, truncating at `u16::MAX` bytes on a
/// char boundary.
pub(crate) fn put_long_str(out: &mut BytesMut, s: &str) {
    let mut end = s.len().min(usize::from(u16::MAX));
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    let body = s.get(..end).unwrap_or_default();
    let len = u16::try_from(body.len()).unwrap_or(u16::MAX);
    out.put_u16(len);
    out.put_slice(body.as_bytes());
}
