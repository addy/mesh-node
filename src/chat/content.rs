use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use crate::chat::message::MAX_PLAINTEXT_LEN;
use crate::error::{MeshError, Result};

/// Version 1 magic prefix byte identifying a bincode-encoded [`ChatContent`]
/// inside an E2EE `ChatMessage` plaintext.
pub const CONTENT_MAGIC_V1: u8 = 0x01;

/// Maximum UTF-8 byte length of a reaction emoji string.
pub const MAX_EMOJI_LEN: usize = 32;

/// Maximum UTF-8 byte length of a file offer filename.
pub const MAX_FILENAME_LEN: usize = 256;

/// Maximum UTF-8 byte length of a structured text/edit body (leaving headroom
/// for the magic prefix, enum discriminant, and bincode framing inside
/// [`MAX_PLAINTEXT_LEN`]).
pub const MAX_BODY_LEN: usize = MAX_PLAINTEXT_LEN - 64;

/// Structured, versioned rich-messaging payload carried inside the encrypted
/// `ChatMessage` plaintext.
///
/// Legacy / raw UTF-8 callers that do not prefix [`CONTENT_MAGIC_V1`] decode
/// seamlessly into [`ChatContent::Text`] with `reply_to: None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChatContent {
    Text {
        body: String,
        reply_to: Option<[u8; 16]>,
    },
    Reaction {
        target: [u8; 16],
        emoji: String,
        remove: bool,
    },
    Edit {
        target: [u8; 16],
        new_body: String,
    },
    Delete {
        target: [u8; 16],
    },
    FileOffer {
        transfer_id: [u8; 16],
        filename: String,
        size: u64,
        sha256: [u8; 32],
        /// Random 32-byte per-transfer ChaCha20-Poly1305 key, protected end-to-end
        /// inside the Double Ratchet (DM) or Epoch Sender Keys (Broadcast/Room) ciphertext!
        transfer_key: [u8; 32],
    },
}

impl ChatContent {
    /// Validate field bounds and encode as `[CONTENT_MAGIC_V1][bincode(self)]`.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let encoded = bincode::serialize(self).map_err(MeshError::Codec)?;
        if 1 + encoded.len() > MAX_PLAINTEXT_LEN {
            return Err(MeshError::InvalidInput(format!(
                "encoded chat content length {} exceeds maximum {MAX_PLAINTEXT_LEN} bytes",
                1 + encoded.len()
            )));
        }
        let mut out = Vec::with_capacity(1 + encoded.len());
        out.push(CONTENT_MAGIC_V1);
        out.extend_from_slice(&encoded);
        Ok(out)
    }

    /// Decode decrypted plaintext bytes into a [`ChatContent`].
    ///
    /// If the payload begins with [`CONTENT_MAGIC_V1`] and deserializes cleanly
    /// within [`MAX_PLAINTEXT_LEN`] and field bounds, returns the structured
    /// variant; otherwise falls back seamlessly to raw UTF-8 `ChatContent::Text`.
    pub fn decode(plaintext: &[u8]) -> ChatContent {
        if plaintext.first() == Some(&CONTENT_MAGIC_V1) {
            use bincode::Options;
            if let Ok(content) = bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .reject_trailing_bytes()
                .with_limit(MAX_PLAINTEXT_LEN as u64)
                .deserialize::<ChatContent>(&plaintext[1..])
            {
                if content.validate().is_ok() {
                    return content;
                }
            }
        }
        ChatContent::Text {
            body: String::from_utf8_lossy(plaintext).into_owned(),
            reply_to: None,
        }
    }

    /// Plain text preview for display/search, when this variant carries a displayable summary.
    pub fn display_text(&self) -> Option<Cow<'_, str>> {
        match self {
            ChatContent::Text { body, .. } => Some(Cow::Borrowed(body.as_str())),
            ChatContent::Edit { new_body, .. } => Some(Cow::Borrowed(new_body.as_str())),
            ChatContent::FileOffer { filename, size, .. } => {
                Some(Cow::Owned(format!("[file offer: {filename} ({size} bytes)]")))
            }
            ChatContent::Reaction { .. } | ChatContent::Delete { .. } => None,
        }
    }

    fn validate(&self) -> Result<()> {
        match self {
            ChatContent::Text { body, .. } => {
                if body.len() > MAX_BODY_LEN {
                    return Err(MeshError::InvalidInput(format!(
                        "message body length {} exceeds maximum {MAX_BODY_LEN} bytes",
                        body.len()
                    )));
                }
            }
            ChatContent::Reaction { emoji, .. } => {
                if emoji.is_empty() || emoji.len() > MAX_EMOJI_LEN {
                    return Err(MeshError::InvalidInput(format!(
                        "reaction emoji length {} must be 1..={MAX_EMOJI_LEN} bytes",
                        emoji.len()
                    )));
                }
            }
            ChatContent::Edit { new_body, .. } => {
                if new_body.len() > MAX_BODY_LEN {
                    return Err(MeshError::InvalidInput(format!(
                        "edited body length {} exceeds maximum {MAX_BODY_LEN} bytes",
                        new_body.len()
                    )));
                }
            }
            ChatContent::Delete { .. } => {}
            ChatContent::FileOffer { filename, .. } => {
                if filename.is_empty() || filename.len() > MAX_FILENAME_LEN {
                    return Err(MeshError::InvalidInput(format!(
                        "file offer filename length {} must be 1..={MAX_FILENAME_LEN} bytes",
                        filename.len()
                    )));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_variants() {
        let target = [0xABu8; 16];

        let cases = vec![
            ChatContent::Text {
                body: "hello mesh!".into(),
                reply_to: None,
            },
            ChatContent::Text {
                body: "replying with 🚀".into(),
                reply_to: Some(target),
            },
            ChatContent::Reaction {
                target,
                emoji: "👍".into(),
                remove: false,
            },
            ChatContent::Reaction {
                target,
                emoji: "🔥".into(),
                remove: true,
            },
            ChatContent::Edit {
                target,
                new_body: "corrected text".into(),
            },
            ChatContent::Delete { target },
            ChatContent::FileOffer {
                transfer_id: target,
                filename: "report-2026.pdf".into(),
                size: 131_072,
                sha256: [0xCDu8; 32],
                transfer_key: [0xEFu8; 32],
            },
        ];

        for case in cases {
            let encoded = case.encode().expect("valid content must encode");
            assert_eq!(encoded[0], CONTENT_MAGIC_V1);
            let decoded = ChatContent::decode(&encoded);
            assert_eq!(decoded, case);
        }
    }

    #[test]
    fn rejects_oversized_and_invalid_fields() {
        let target = [1u8; 16];

        let too_big_text = ChatContent::Text {
            body: "a".repeat(MAX_BODY_LEN + 1),
            reply_to: None,
        };
        assert!(matches!(
            too_big_text.encode(),
            Err(MeshError::InvalidInput(_))
        ));

        let max_text = ChatContent::Text {
            body: "a".repeat(MAX_BODY_LEN),
            reply_to: Some(target),
        };
        assert!(max_text.encode().is_ok());

        let too_big_edit = ChatContent::Edit {
            target,
            new_body: "b".repeat(MAX_BODY_LEN + 1),
        };
        assert!(matches!(
            too_big_edit.encode(),
            Err(MeshError::InvalidInput(_))
        ));

        let too_big_emoji = ChatContent::Reaction {
            target,
            emoji: "x".repeat(MAX_EMOJI_LEN + 1),
            remove: false,
        };
        assert!(matches!(
            too_big_emoji.encode(),
            Err(MeshError::InvalidInput(_))
        ));

        let empty_emoji = ChatContent::Reaction {
            target,
            emoji: String::new(),
            remove: false,
        };
        assert!(matches!(
            empty_emoji.encode(),
            Err(MeshError::InvalidInput(_))
        ));

        let empty_filename = ChatContent::FileOffer {
            transfer_id: target,
            filename: String::new(),
            size: 10,
            sha256: [0u8; 32],
            transfer_key: [1u8; 32],
        };
        assert!(matches!(
            empty_filename.encode(),
            Err(MeshError::InvalidInput(_))
        ));

        let long_filename = ChatContent::FileOffer {
            transfer_id: target,
            filename: "f".repeat(MAX_FILENAME_LEN + 1),
            size: 10,
            sha256: [0u8; 32],
            transfer_key: [1u8; 32],
        };
        assert!(matches!(
            long_filename.encode(),
            Err(MeshError::InvalidInput(_))
        ));

        let max_filename = ChatContent::FileOffer {
            transfer_id: target,
            filename: "f".repeat(MAX_FILENAME_LEN),
            size: 10,
            sha256: [0u8; 32],
            transfer_key: [1u8; 32],
        };
        assert!(max_filename.encode().is_ok());
    }

    #[test]
    fn decodes_raw_utf8_backward_compatibly_and_handles_corrupt_magic() {
        let plain = b"legacy plaintext message \xf0\x9f\x8c\x90";
        assert_eq!(
            ChatContent::decode(plain),
            ChatContent::Text {
                body: "legacy plaintext message 🌐".into(),
                reply_to: None,
            }
        );

        // Trailing garbage after a valid v1 payload is rejected and falls back cleanly.
        let mut with_trailing = ChatContent::Delete { target: [7u8; 16] }
            .encode()
            .unwrap();
        with_trailing.push(0xFF);
        assert!(matches!(
            ChatContent::decode(&with_trailing),
            ChatContent::Text { reply_to: None, .. }
        ));

        // Raw bytes starting with 0x01 that aren't valid bincode fall back cleanly.
        let corrupt = [CONTENT_MAGIC_V1, 0xFF, 0xFF, 0xFF];
        assert!(matches!(
            ChatContent::decode(&corrupt),
            ChatContent::Text { reply_to: None, .. }
        ));
    }

    #[test]
    fn display_text_returns_expected_summary() {
        let target = [0u8; 16];
        assert_eq!(
            ChatContent::Text {
                body: "hi".into(),
                reply_to: None,
            }
            .display_text()
            .as_deref(),
            Some("hi")
        );
        assert_eq!(
            ChatContent::Edit {
                target,
                new_body: "updated".into(),
            }
            .display_text()
            .as_deref(),
            Some("updated")
        );
        assert_eq!(
            ChatContent::FileOffer {
                transfer_id: target,
                filename: "hello.txt".into(),
                size: 42,
                sha256: [0u8; 32],
                transfer_key: [0u8; 32],
            }
            .display_text()
            .as_deref(),
            Some("[file offer: hello.txt (42 bytes)]")
        );
        assert_eq!(
            ChatContent::Reaction {
                target,
                emoji: "🎉".into(),
                remove: false,
            }
            .display_text(),
            None
        );
        assert_eq!(ChatContent::Delete { target }.display_text(), None);
    }
}
