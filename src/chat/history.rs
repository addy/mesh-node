use super::message::DecryptedChatMessage;

pub struct ChatHistory {
    messages: Vec<DecryptedChatMessage>,
    max_messages: usize,
}

impl ChatHistory {
    pub fn new(max_messages: usize) -> Self {
        Self {
            messages: Vec::new(),
            max_messages,
        }
    }

    pub fn append(&mut self, msg: DecryptedChatMessage) {
        if self.messages.len() >= self.max_messages {
            self.messages.remove(0);
        }
        self.messages.push(msg);
    }

    pub fn after(&self, timestamp_ms: u64) -> Vec<&DecryptedChatMessage> {
        self.messages
            .iter()
            .filter(|m| m.timestamp_ms > timestamp_ms)
            .collect()
    }

    pub fn all(&self) -> &[DecryptedChatMessage] {
        &self.messages
    }
}
