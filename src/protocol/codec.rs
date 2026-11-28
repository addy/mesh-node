use bytes::{Buf, BufMut, BytesMut};
use tokio_util::codec::{Decoder, Encoder};

use crate::protocol::messages::Message;

/// Maximum wire frame length (2 MiB). Rejects oversized length prefixes before
/// allocation and prevents silent `u32` truncation on encode.
pub const MAX_FRAME_LEN: usize = 2 * 1024 * 1024;

/// Maximum per-read buffer preallocation (64 KiB) so a 4-byte slowloris header
/// cannot reserve 2 MiB before transmitting body bytes.
const MAX_PREALLOC: usize = 64 * 1024;

/// Length-prefixed codec for framing `Message` over QUIC streams.
///
/// Wire format: [u32 big-endian length][bincode payload]
pub struct MessageCodec;

impl Decoder for MessageCodec {
    type Item = Message;
    type Error = std::io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> std::io::Result<Option<Message>> {
        if src.len() < 4 {
            return Ok(None);
        }

        let len = u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as usize;
        if len > MAX_FRAME_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("frame length {len} exceeds maximum {MAX_FRAME_LEN}"),
            ));
        }

        let total = 4usize.checked_add(len).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "frame length overflow")
        })?;
        if src.len() < total {
            src.reserve((total - src.len()).min(MAX_PREALLOC));
            return Ok(None);
        }

        src.advance(4);
        let data = src.split_to(len);
        let msg = Message::decode(&data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(Some(msg))
    }
}

impl Encoder<Message> for MessageCodec {
    type Error = std::io::Error;

    fn encode(&mut self, item: Message, dst: &mut BytesMut) -> std::io::Result<()> {
        let payload = item
            .encode()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        if payload.len() > MAX_FRAME_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "frame length {} exceeds maximum {MAX_FRAME_LEN}",
                    payload.len()
                ),
            ));
        }
        let len = u32::try_from(payload.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame length exceeds u32")
        })?;
        dst.reserve(4 + payload.len());
        dst.put_u32(len);
        dst.extend_from_slice(&payload);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::NodeId;
    use crate::protocol::messages::MessageId;

    #[test]
    fn codec_roundtrip() {
        let mut codec = MessageCodec;
        let msg = Message::Gossip {
            message_id: MessageId::new(),
            from: NodeId::random(),
            origin: NodeId::random(),
            payload: b"test".to_vec(),
        };

        let mut buf = BytesMut::new();
        codec.encode(msg, &mut buf).unwrap();

        let decoded = codec.decode(&mut buf).unwrap().unwrap();
        match decoded {
            Message::Gossip { payload, .. } => assert_eq!(payload, b"test"),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn codec_partial_read() {
        let mut codec = MessageCodec;
        let msg = Message::Leave {
            id: NodeId::random(),
        };

        let mut full = BytesMut::new();
        codec.encode(msg, &mut full).unwrap();

        // Feed only 2 bytes - should return None
        let mut partial = full.split_to(2);
        assert!(codec.decode(&mut partial).unwrap().is_none());

        // Feed the rest
        partial.unsplit(full);
        let decoded = codec.decode(&mut partial).unwrap().unwrap();
        assert!(matches!(decoded, Message::Leave { .. }));
    }

    #[test]
    fn codec_rejects_max_u32_header_without_oom() {
        let mut codec = MessageCodec;
        let mut buf = BytesMut::from(&[0xFF, 0xFF, 0xFF, 0xFF][..]);
        let err = codec.decode(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn codec_rejects_oversized_frame_on_decode_and_encode() {
        let mut codec = MessageCodec;

        // Decode: MAX_FRAME_LEN + 1
        let over = (MAX_FRAME_LEN as u32) + 1;
        let mut buf = BytesMut::from(&over.to_be_bytes()[..]);
        let err = codec.decode(&mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // Encode: payload > MAX_FRAME_LEN
        let big = Message::Gossip {
            message_id: MessageId::new(),
            from: NodeId::random(),
            origin: NodeId::random(),
            payload: vec![0u8; MAX_FRAME_LEN + 16],
        };
        let mut dst = BytesMut::new();
        let err = codec.encode(big, &mut dst).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn codec_caps_preallocation_on_slowloris_header() {
        let mut codec = MessageCodec;
        let declared = MAX_FRAME_LEN as u32;
        let mut buf = BytesMut::from(&declared.to_be_bytes()[..]);
        assert!(codec.decode(&mut buf).unwrap().is_none());
        // Should not have reserved the full 2 MiB from a 4-byte header.
        assert!(
            buf.capacity() < MAX_FRAME_LEN,
            "capacity {} should be capped well below MAX_FRAME_LEN {}",
            buf.capacity(),
            MAX_FRAME_LEN
        );
    }

    #[test]
    fn message_decode_rejects_trailing_bytes() {
        let msg = Message::Leave {
            id: NodeId::random(),
        };
        let mut encoded = msg.encode().unwrap();
        encoded.push(0xAA);
        assert!(Message::decode(&encoded).is_err());
    }
}
