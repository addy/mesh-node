use bytes::{Buf, BufMut, BytesMut};
use tokio_util::codec::{Decoder, Encoder};

use crate::protocol::messages::Message;

/// Length-prefixed codec for framing `Message` over TCP.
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

        if src.len() < 4 + len {
            src.reserve(4 + len - src.len());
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
        dst.reserve(4 + payload.len());
        dst.put_u32(payload.len() as u32);
        dst.extend_from_slice(&payload);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::NodeId;
    use crate::protocol::messages::MessageId;
    use uuid::Uuid;

    #[test]
    fn codec_roundtrip() {
        let mut codec = MessageCodec;
        let msg = Message::Gossip {
            message_id: MessageId::new(),
            from: NodeId(Uuid::new_v4()),
            origin: NodeId(Uuid::new_v4()),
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
            id: NodeId(Uuid::new_v4()),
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
}
