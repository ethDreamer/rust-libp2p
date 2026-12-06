#![cfg_attr(docsrs, feature(doc_cfg, doc_auto_cfg))]

use std::{io, marker::PhantomData, ops::Range};

use asynchronous_codec::{Decoder, Encoder};
use bytes::{Buf, BytesMut};
use prost::{
    Message,
    encoding::{DecodeContext, WireType},
};

mod generated;

#[doc(hidden)] // NOT public API. Do not use.
pub use generated::test as proto;

/// [`Codec`] implements [`Encoder`] and [`Decoder`], uses [`unsigned_varint`]
///
/// to prefix messages with their length and uses [`prost`] and a provided
/// `struct` implementing [`prost::Message`] to do the encoding.
#[derive(Debug, Clone)]
pub struct Codec<In, Out = In> {
    max_message_len_bytes: usize,
    phantom: PhantomData<(In, Out)>,
}

impl<In, Out> Codec<In, Out> {
    /// Create new [`Codec`].
    ///
    /// Parameter `max_message_len_bytes` determines the maximum length of the
    /// Protobuf message. The limit does not include the bytes needed for the
    /// [`unsigned_varint`].
    pub fn new(max_message_len_bytes: usize) -> Self {
        Self {
            max_message_len_bytes,
            phantom: PhantomData,
        }
    }
}

impl<In: Message, Out> Encoder for Codec<In, Out> {
    type Item<'a> = In;
    type Error = Error;

    fn encode(&mut self, item: Self::Item<'_>, dst: &mut BytesMut) -> Result<(), Self::Error> {
        let message_length = item.encoded_len();

        let mut uvi_buf = unsigned_varint::encode::usize_buffer();
        let encoded_length = unsigned_varint::encode::usize(message_length, &mut uvi_buf);
        dst.reserve(encoded_length.len() + message_length);
        dst.extend_from_slice(encoded_length);

        item.encode(dst).map_err(io::Error::other)?;

        Ok(())
    }
}

impl<In, Out> Decoder for Codec<In, Out>
where
    Out: Message + Default,
{
    type Item = Out;
    type Error = Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        self.decode_inspecting(src, |_, _, _| {})
    }
}

impl<In, Out: Message + Default> Codec<In, Out> {
    /// Inspect the original frame and its exact prefix width after successful protobuf decoding.
    /// The read buffer retains later frames and their partial prefixes.
    pub fn decode_inspecting(
        &mut self,
        src: &mut BytesMut,
        inspect: impl FnOnce(&[u8], usize, &Out),
    ) -> Result<Option<Out>, Error> {
        let (message_length, remaining) = match unsigned_varint::decode::usize(src) {
            Ok((len, remaining)) => (len, remaining),
            Err(unsigned_varint::decode::Error::Insufficient) => return Ok(None),
            Err(e) => return Err(Error(io::Error::new(io::ErrorKind::InvalidData, e))),
        };

        if message_length > self.max_message_len_bytes {
            return Err(Error(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "message with {message_length}b exceeds maximum of {}b",
                    self.max_message_len_bytes
                ),
            )));
        }

        // Compute how many bytes the varint itself consumed.
        let varint_length = src.len() - remaining.len();

        // Ensure we can read an entire message.
        let Some(total_length) = message_length
            .checked_add(varint_length)
            .filter(|length| *length <= src.len())
        else {
            return Ok(None);
        };

        // Keep the original wire bytes, including prefix, while prost reads an immutable slice.
        let frame = src.split_to(total_length);
        let mut message_bytes = &frame[..];
        message_bytes.advance(varint_length);
        let message = Out::decode(message_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        inspect(&frame, varint_length, &message);

        Ok(Some(message))
    }
}

#[derive(thiserror::Error, Debug)]
#[error("Failed to encode/decode message: {0}")]
pub struct Error(#[from] io::Error);

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        e.0
    }
}

/// Consumes the varint length prefix from a length-prefixed buffer.
/// Advances the buffer past the prefix, positioning it at the message bytes.
///
/// The `max_message_length` limit is applied to the length declared by the
/// prefix, i.e. to the single length-delimited message. Bytes of subsequent
/// messages that may follow in `buf` are not taken into account.
///
/// Returns `Ok(false)` if the prefix or the message body is not complete yet,
/// leaving `buf` untouched.
pub fn consume_message_prefix(buf: &mut &[u8], max_message_length: usize) -> io::Result<bool> {
    let (message_length, remaining) = match unsigned_varint::decode::usize(buf) {
        Ok((len, remaining)) => (len, remaining),
        Err(unsigned_varint::decode::Error::Insufficient) => return Ok(false),
        Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
    };
    if message_length > max_message_length {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("message with {message_length}b exceeds maximum of {max_message_length}b"),
        ));
    }
    if remaining.len() < message_length {
        return Ok(false);
    }
    // Advance buffer past the length prefix, capping at the end of the buffer.
    *buf = &remaining[..message_length];
    Ok(true)
}

/// Decodes a protobuf field key (tag + wire type) and returns them.
/// Advances the buffer past the key only (does NOT consume the field value).
pub fn decode_field_tag(buf: &mut &[u8]) -> io::Result<(u32, WireType)> {
    use prost::encoding::decode_key;
    decode_key(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Consumes a length-delimited protobuf message from the buffer.
/// Advances the buffer past the message.
pub fn consume_message(wire_type: WireType, tag: u32, buf: &mut &[u8]) -> io::Result<()> {
    use prost::encoding::skip_field;
    skip_field(wire_type, tag, buf, DecodeContext::default())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// One complete protobuf field in its original encoded form.
#[derive(Clone, Copy)]
pub struct WireField<'a> {
    /// Protobuf tag.
    pub tag: u32,
    /// Decoded protobuf wire type.
    pub wire_type: WireType,
    /// Full field, including the actual key and, where present, length prefix.
    pub bytes: &'a [u8],
    /// Value of a length-delimited field.
    pub value: Option<&'a [u8]>,
}

impl<'a> WireField<'a> {
    /// Return the next field without normalizing, allocating or copying its wire bytes.
    pub fn read(buf: &mut &'a [u8]) -> Option<Self> {
        let start = *buf;
        let (tag, wire_type) = decode_field_tag(buf).ok()?;
        let value = if wire_type == WireType::LengthDelimited {
            // Protobuf fields use prost's varint rules, including non-minimal widths.
            let len = usize::try_from(prost::encoding::decode_varint(buf).ok()?).ok()?;
            let (value, rest) = buf.split_at_checked(len)?;
            *buf = rest;
            Some(value)
        } else {
            consume_message(wire_type, tag, buf).ok()?;
            None
        };
        Some(Self {
            tag,
            wire_type,
            bytes: start.get(..start.len().checked_sub(buf.len())?)?,
            value,
        })
    }

    /// Original key and length width of a length-delimited field.
    pub fn header_len(self) -> usize {
        self.bytes
            .len()
            .saturating_sub(self.value.map_or(0, <[u8]>::len))
    }
}

/// Split an already complete frame into its actual prefix length and payload.
pub fn wire_frame(frame: &[u8]) -> Option<(usize, &[u8])> {
    let (length, payload) = unsigned_varint::decode::usize(frame).ok()?;
    (payload.len() == length).then(|| (frame.len() - payload.len(), payload))
}

/// Locate the data value and up to two intrinsic control values in an encoded,
/// length-prefixed frame with a single object owner. Any other recognized fields
/// and the keys and length prefixes are outside the returned value ranges.
/// Returns `None` for an unexpected wire shape, tag, duplicate field or extra entry.
pub fn object_value_ranges(
    frame: &[u8],
    envelope_tag: Option<u32>,
    recognized_tags: &[u32],
    data_tag: u32,
    control_tags: [u32; 2],
) -> Option<[Range<usize>; 3]> {
    fn take_value<'a>(buf: &mut &'a [u8]) -> Option<(u32, &'a [u8])> {
        let (tag, wire_type) = decode_field_tag(buf).ok()?;
        if wire_type != WireType::LengthDelimited {
            return None;
        }
        let (len, remaining) = unsigned_varint::decode::usize(buf).ok()?;
        let (field, rest) = remaining.split_at_checked(len)?;
        *buf = rest;
        Some((tag, field))
    }

    let (len, mut object) = unsigned_varint::decode::usize(frame).ok()?;
    if object.len() != len {
        return None;
    }
    if let Some(expected) = envelope_tag {
        let (tag, message) = take_value(&mut object)?;
        if tag != expected || !object.is_empty() {
            return None;
        }
        object = message;
    }

    let mut ranges = [0..0, 0..0, 0..0];
    let mut seen = 0u64;
    while !object.is_empty() {
        let (tag, value) = take_value(&mut object)?;
        let bit = 1u64.checked_shl(tag)?;
        if seen & bit != 0 || !recognized_tags.contains(&tag) {
            return None;
        }
        seen |= bit;
        let index = [data_tag, control_tags[0], control_tags[1]]
            .iter()
            .position(|&field_tag| field_tag == tag);
        if let Some(range) = index.and_then(|index| ranges.get_mut(index)) {
            let start = (value.as_ptr() as usize).checked_sub(frame.as_ptr() as usize)?;
            *range = start..start.checked_add(value.len())?;
        }
    }
    Some(ranges)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use asynchronous_codec::FramedRead;
    use futures::{FutureExt, StreamExt, io::Cursor};
    use quickcheck::{Arbitrary, Gen, QuickCheck};

    use super::*;

    #[test]
    fn honors_max_message_length() {
        let codec = Codec::<Dummy>::new(1);
        let mut src = varint_zeroes(100);

        let mut read = FramedRead::new(Cursor::new(&mut src), codec);
        let err = read.next().now_or_never().unwrap().unwrap().unwrap_err();

        assert_eq!(
            err.source().unwrap().to_string(),
            "message with 100b exceeds maximum of 1b"
        )
    }

    #[test]
    fn empty_bytes_mut_does_not_panic() {
        let mut codec = Codec::<Dummy>::new(100);

        let mut src = varint_zeroes(100);
        src.truncate(50);

        let result = codec.decode(&mut src);

        assert!(result.unwrap().is_none());
        assert_eq!(
            src.len(),
            50,
            "to not modify `src` if we cannot read a full message"
        )
    }

    #[test]
    fn only_partial_message_in_bytes_mut_does_not_panic() {
        let mut codec = Codec::<Dummy>::new(100);

        let result = codec.decode(&mut BytesMut::new());

        assert!(result.unwrap().is_none());
    }

    #[test]
    fn consume_message_prefix_enforces_max_message_length() {
        let src = varint_zeroes(100);

        // Declared length within the limit, body present: consumes the message.
        let mut buf: &[u8] = &src;
        assert!(consume_message_prefix(&mut buf, 100).unwrap());
        assert_eq!(buf.len(), 100);

        // Declared length over the limit: error.
        let mut buf: &[u8] = &src;
        assert!(consume_message_prefix(&mut buf, 99).is_err());

        // Declared length over the limit, body not yet arrived: error as soon as
        // the prefix is parsed, without waiting for the declared payload.
        let mut partial = varint_zeroes(100);
        partial.truncate(5);
        let mut buf: &[u8] = &partial;
        assert!(consume_message_prefix(&mut buf, 99).is_err());

        // Incomplete body within the limit: `Ok(false)` and buffer untouched.
        let mut partial = varint_zeroes(100);
        partial.truncate(50);
        let mut buf: &[u8] = &partial;
        assert!(!consume_message_prefix(&mut buf, 100).unwrap());
        assert_eq!(buf.len(), 50);
    }

    #[test]
    fn handles_arbitrary_initial_capacity() {
        fn prop(message: proto::Message, initial_capacity: u16) {
            let mut buffer = BytesMut::with_capacity(initial_capacity as usize);
            let mut codec = Codec::<proto::Message>::new(u32::MAX as usize);

            codec.encode(message.clone(), &mut buffer).unwrap();
            let decoded = codec.decode(&mut buffer).unwrap().unwrap();

            assert_eq!(message, decoded);
        }

        QuickCheck::new().quickcheck(prop as fn(_, _) -> _)
    }

    /// Constructs a [`BytesMut`] of the provided length where the message is all zeros.
    fn varint_zeroes(length: usize) -> BytesMut {
        let mut buf = unsigned_varint::encode::usize_buffer();
        let encoded_length = unsigned_varint::encode::usize(length, &mut buf);

        let mut src = BytesMut::new();
        src.extend_from_slice(encoded_length);
        src.extend(std::iter::repeat_n(0, length));
        src
    }

    impl Arbitrary for proto::Message {
        fn arbitrary(g: &mut Gen) -> Self {
            Self {
                data: Vec::arbitrary(g),
            }
        }
    }

    /// Dummy message type for tests that don't need real decoding.
    #[derive(Debug, Default)]
    struct Dummy;

    impl Message for Dummy {
        fn encode_raw(&self, _buf: &mut impl bytes::BufMut)
        where
            Self: Sized,
        {
            unimplemented!()
        }

        fn merge_field(
            &mut self,
            _tag: u32,
            _wire_type: prost::encoding::WireType,
            _buf: &mut impl bytes::Buf,
            _ctx: prost::encoding::DecodeContext,
        ) -> Result<(), prost::DecodeError>
        where
            Self: Sized,
        {
            unimplemented!()
        }

        fn encoded_len(&self) -> usize {
            unimplemented!()
        }

        fn clear(&mut self) {
            unimplemented!()
        }
    }
}
