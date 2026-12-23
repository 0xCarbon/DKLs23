use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::BTreeMap;

pub trait MessageTag: Serialize + DeserializeOwned {
    const TAG: u8;
}

#[derive(Debug, Clone)]
pub enum MessageError {
    Serialization(String),
    Deserialization(String),
    TagMismatch { expected: u8, found: u8 },
    NotFound { sender: u8 },
    InvalidFrame(String),
}

impl std::fmt::Display for MessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Serialization(s) => write!(f, "serialization error: {s}"),
            Self::Deserialization(s) => write!(f, "deserialization error: {s}"),
            Self::TagMismatch { expected, found } => {
                write!(
                    f,
                    "tag mismatch: expected {expected:#04x}, found {found:#04x}"
                )
            }
            Self::NotFound { sender } => write!(f, "message not found for sender {sender}"),
            Self::InvalidFrame(s) => write!(f, "invalid frame: {s}"),
        }
    }
}

impl std::error::Error for MessageError {}

#[derive(Clone, Serialize, Deserialize)]
pub struct PhaseOutput {
    pub broadcasts: Vec<Vec<u8>>,
    pub p2p: BTreeMap<u8, Vec<u8>>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PhaseInput {
    pub broadcasts: BTreeMap<u8, Vec<u8>>,
    pub p2p: BTreeMap<u8, Vec<u8>>,
}

/// Point-to-point frames carry seeds: `Debug` shows only the party indices.
struct RedactedFrames<'a>(&'a BTreeMap<u8, Vec<u8>>);

impl std::fmt::Debug for RedactedFrames<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map()
            .entries(self.0.keys().map(|k| (k, format_args!("<redacted>"))))
            .finish()
    }
}

impl std::fmt::Debug for PhaseOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhaseOutput")
            .field("broadcasts", &self.broadcasts)
            .field("p2p", &RedactedFrames(&self.p2p))
            .finish()
    }
}

impl std::fmt::Debug for PhaseInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhaseInput")
            .field("broadcasts", &self.broadcasts)
            .field("p2p", &RedactedFrames(&self.p2p))
            .finish()
    }
}

const FRAME_HEADER_LEN: usize = 5; // 1 byte tag + 4 bytes length

fn encode_frame<T: MessageTag>(message: &T) -> Result<Vec<u8>, MessageError> {
    // Serialize straight after a placeholder header, then fill in the length.
    let mut buf = vec![T::TAG, 0, 0, 0, 0];
    buf = postcard::to_extend(message, buf)
        .map_err(|e| MessageError::Serialization(e.to_string()))?;
    let len = u32::try_from(buf.len() - FRAME_HEADER_LEN)
        .map_err(|_| MessageError::Serialization("payload exceeds u32::MAX".into()))?;
    buf[1..FRAME_HEADER_LEN].copy_from_slice(&len.to_be_bytes());
    Ok(buf)
}

fn find_in_stream<T: MessageTag>(stream: &[u8]) -> Result<T, MessageError> {
    let mut offset = 0;
    // `offset <= stream.len()` holds throughout, so the remaining length is
    // computed by subtraction; adding a peer-supplied length could overflow
    // `usize` on 32-bit targets.
    while offset < stream.len() {
        if stream.len() - offset < FRAME_HEADER_LEN {
            return Err(MessageError::InvalidFrame("truncated header".into()));
        }
        let tag = stream[offset];
        let len = u32::from_be_bytes([
            stream[offset + 1],
            stream[offset + 2],
            stream[offset + 3],
            stream[offset + 4],
        ]) as usize;
        offset += FRAME_HEADER_LEN;
        if stream.len() - offset < len {
            return Err(MessageError::InvalidFrame("truncated payload".into()));
        }
        if tag == T::TAG {
            // Deserialize from the payload slice only: postcard reads every
            // element from the input, so an internal length prefix cannot
            // claim more data than the frame header already validated. The
            // payload must be consumed exactly.
            let payload = &stream[offset..offset + len];
            let (message, rest) = postcard::take_from_bytes::<T>(payload)
                .map_err(|e| MessageError::Deserialization(e.to_string()))?;
            if !rest.is_empty() {
                return Err(MessageError::Deserialization(format!(
                    "{} trailing bytes after payload",
                    rest.len()
                )));
            }
            return Ok(message);
        }
        offset += len;
    }
    // Tag never matched — caller wraps with the sender index.
    Err(MessageError::NotFound { sender: 0 })
}

impl Default for PhaseOutput {
    fn default() -> Self {
        Self::new()
    }
}

impl PhaseOutput {
    #[must_use]
    pub fn new() -> Self {
        PhaseOutput {
            broadcasts: Vec::new(),
            p2p: BTreeMap::new(),
        }
    }

    pub fn add_broadcast<T: MessageTag>(&mut self, message: &T) -> Result<(), MessageError> {
        self.broadcasts.push(encode_frame(message)?);
        Ok(())
    }

    pub fn add_p2p<T: MessageTag>(
        &mut self,
        receiver: u8,
        message: &T,
    ) -> Result<(), MessageError> {
        self.p2p
            .entry(receiver)
            .or_default()
            .extend_from_slice(&encode_frame(message)?);
        Ok(())
    }
}

impl PhaseInput {
    pub fn get_broadcast<T: MessageTag>(&self, sender: u8) -> Result<T, MessageError> {
        let stream = self
            .broadcasts
            .get(&sender)
            .ok_or(MessageError::NotFound { sender })?;
        find_in_stream::<T>(stream).map_err(|e| match e {
            MessageError::NotFound { .. } => MessageError::NotFound { sender },
            other => other,
        })
    }

    pub fn get_p2p<T: MessageTag>(&self, sender: u8) -> Result<T, MessageError> {
        let stream = self
            .p2p
            .get(&sender)
            .ok_or(MessageError::NotFound { sender })?;
        find_in_stream::<T>(stream).map_err(|e| match e {
            MessageError::NotFound { .. } => MessageError::NotFound { sender },
            other => other,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_debug_redacts_p2p_frames() {
        let p2p = BTreeMap::from([(2, vec![7; 4])]);
        let output = PhaseOutput {
            broadcasts: vec![vec![1]],
            p2p: p2p.clone(),
        };
        let input = PhaseInput {
            broadcasts: BTreeMap::from([(1, vec![1])]),
            p2p,
        };
        assert_eq!(
            format!("{output:?}"),
            "PhaseOutput { broadcasts: [[1]], p2p: {2: <redacted>} }"
        );
        assert_eq!(
            format!("{input:?}"),
            "PhaseInput { broadcasts: {1: [1]}, p2p: {2: <redacted>} }"
        );
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    struct MsgA {
        value: u32,
    }

    const MSG_A_TAG: u8 = 0xA0;
    impl MessageTag for MsgA {
        const TAG: u8 = MSG_A_TAG;
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    struct MsgB {
        name: String,
    }

    const MSG_B_TAG: u8 = 0xB0;
    impl MessageTag for MsgB {
        const TAG: u8 = MSG_B_TAG;
    }

    #[test]
    fn test_broadcast_round_trip() {
        const TEST_VALUE_A: u32 = 42;
        let msg = MsgA {
            value: TEST_VALUE_A,
        };
        let mut output = PhaseOutput::new();
        output.add_broadcast(&msg).unwrap();

        // Simulate network: sender 1's broadcasts → receiver's input
        let mut input = PhaseInput {
            broadcasts: BTreeMap::new(),
            p2p: BTreeMap::new(),
        };
        for blob in &output.broadcasts {
            input
                .broadcasts
                .entry(1)
                .or_default()
                .extend_from_slice(blob);
        }

        let decoded: MsgA = input.get_broadcast(1).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn test_p2p_round_trip() {
        const TEST_VALUE_B: u32 = 99;
        let msg = MsgA {
            value: TEST_VALUE_B,
        };
        let mut output = PhaseOutput::new();
        output.add_p2p(2, &msg).unwrap();

        // Simulate network: sender 1's p2p[2] → receiver 2's p2p[1]
        let mut input = PhaseInput {
            broadcasts: BTreeMap::new(),
            p2p: BTreeMap::new(),
        };
        input.p2p.insert(1, output.p2p[&2].clone());

        let decoded: MsgA = input.get_p2p(1).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn test_tag_mismatch() {
        let msg = MsgA { value: 1 };
        let mut output = PhaseOutput::new();
        output.add_broadcast(&msg).unwrap();

        let mut input = PhaseInput {
            broadcasts: BTreeMap::new(),
            p2p: BTreeMap::new(),
        };
        for blob in &output.broadcasts {
            input
                .broadcasts
                .entry(1)
                .or_default()
                .extend_from_slice(blob);
        }

        // Try to decode as MsgB — should fail with NotFound
        let result = input.get_broadcast::<MsgB>(1);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            MessageError::NotFound { sender: 1 }
        ));
    }

    #[test]
    fn test_multiple_p2p_same_receiver() {
        let msg_a = MsgA { value: 7 };
        let msg_b = MsgB {
            name: "hello".into(),
        };

        let mut output = PhaseOutput::new();
        output.add_p2p(2, &msg_a).unwrap();
        output.add_p2p(2, &msg_b).unwrap();

        // Both frames are in the same byte stream for receiver 2
        let mut input = PhaseInput {
            broadcasts: BTreeMap::new(),
            p2p: BTreeMap::new(),
        };
        input.p2p.insert(1, output.p2p[&2].clone());

        let decoded_a: MsgA = input.get_p2p(1).unwrap();
        let decoded_b: MsgB = input.get_p2p(1).unwrap();
        assert_eq!(decoded_a, msg_a);
        assert_eq!(decoded_b, msg_b);
    }

    #[test]
    fn test_multiple_broadcasts_same_sender() {
        let msg_a = MsgA { value: 10 };
        let msg_b = MsgB {
            name: "world".into(),
        };

        let mut output = PhaseOutput::new();
        output.add_broadcast(&msg_a).unwrap();
        output.add_broadcast(&msg_b).unwrap();

        // Concatenate all broadcast blobs into one stream for sender 1
        let mut input = PhaseInput {
            broadcasts: BTreeMap::new(),
            p2p: BTreeMap::new(),
        };
        for blob in &output.broadcasts {
            input
                .broadcasts
                .entry(1)
                .or_default()
                .extend_from_slice(blob);
        }

        let decoded_a: MsgA = input.get_broadcast(1).unwrap();
        let decoded_b: MsgB = input.get_broadcast(1).unwrap();
        assert_eq!(decoded_a, msg_a);
        assert_eq!(decoded_b, msg_b);
    }

    #[test]
    fn test_missing_sender() {
        let input = PhaseInput {
            broadcasts: BTreeMap::new(),
            p2p: BTreeMap::new(),
        };

        const UNKNOWN_SENDER: u8 = 99;
        let result = input.get_broadcast::<MsgA>(UNKNOWN_SENDER);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            MessageError::NotFound {
                sender: UNKNOWN_SENDER
            }
        ));
    }

    #[test]
    fn test_truncated_frame() {
        let mut input = PhaseInput {
            broadcasts: BTreeMap::new(),
            p2p: BTreeMap::new(),
        };
        // Only 3 bytes — less than the 5-byte header
        input.broadcasts.insert(1, vec![0x00, 0x01, 0x02]);

        let result = input.get_broadcast::<MsgA>(1);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), MessageError::InvalidFrame(_)));
    }

    #[test]
    fn test_large_u32_round_trip() {
        // A value that needs a multi-byte varint.
        let msg = MsgA { value: 100_000 };
        let mut output = PhaseOutput::new();
        output.add_broadcast(&msg).unwrap();

        let mut input = PhaseInput {
            broadcasts: BTreeMap::new(),
            p2p: BTreeMap::new(),
        };
        for blob in &output.broadcasts {
            input
                .broadcasts
                .entry(1)
                .or_default()
                .extend_from_slice(blob);
        }

        let decoded: MsgA = input.get_broadcast(1).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn test_truncated_payload() {
        let mut input = PhaseInput {
            broadcasts: BTreeMap::new(),
            p2p: BTreeMap::new(),
        };
        // Header says 100 bytes of payload but only 2 follow
        let mut buf = vec![0xA0];
        buf.extend_from_slice(&100u32.to_be_bytes());
        buf.extend_from_slice(&[0x00, 0x01]);
        input.broadcasts.insert(1, buf);

        let result = input.get_broadcast::<MsgA>(1);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), MessageError::InvalidFrame(_)));
    }

    fn frame(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![tag];
        buf.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn test_trailing_bytes_rejected() {
        let mut payload = postcard::to_allocvec(&MsgA { value: 5 }).unwrap();
        payload.push(0x00);
        let mut input = PhaseInput {
            broadcasts: BTreeMap::new(),
            p2p: BTreeMap::new(),
        };
        input.broadcasts.insert(1, frame(MSG_A_TAG, &payload));

        assert!(matches!(
            input.get_broadcast::<MsgA>(1).unwrap_err(),
            MessageError::Deserialization(_)
        ));
    }

    #[test]
    fn test_inner_length_prefix_beyond_payload_rejected() {
        // A string claiming u32::MAX bytes inside a 5-byte payload.
        let payload = [0xFF, 0xFF, 0xFF, 0xFF, 0x0F];
        let mut input = PhaseInput {
            broadcasts: BTreeMap::new(),
            p2p: BTreeMap::new(),
        };
        input.broadcasts.insert(1, frame(MSG_B_TAG, &payload));

        assert!(matches!(
            input.get_broadcast::<MsgB>(1).unwrap_err(),
            MessageError::Deserialization(_)
        ));
    }

    #[test]
    fn test_frame_layout() {
        let mut output = PhaseOutput::new();
        output.add_broadcast(&MsgA { value: 300 }).unwrap();
        // tag, big-endian payload length, postcard varint 300 = [0xAC, 0x02].
        assert_eq!(
            output.broadcasts[0],
            vec![MSG_A_TAG, 0, 0, 0, 2, 0xAC, 0x02]
        );
    }

    #[test]
    fn test_frame_length_near_u32_max_rejected() {
        for len in [u32::MAX, u32::MAX - 4] {
            for tag in [MSG_A_TAG, MSG_B_TAG] {
                let mut buf = vec![tag];
                buf.extend_from_slice(&len.to_be_bytes());
                let mut input = PhaseInput {
                    broadcasts: BTreeMap::new(),
                    p2p: BTreeMap::new(),
                };
                input.broadcasts.insert(1, buf);
                assert!(matches!(
                    input.get_broadcast::<MsgA>(1).unwrap_err(),
                    MessageError::InvalidFrame(_)
                ));
            }
        }
    }
}
