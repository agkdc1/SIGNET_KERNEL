use crate::trap::MachineTrapFrame;

pub const FASTPATH_MESSAGE_REGISTER_COUNT: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastpathMessageError {
    WordCountExceedsRegisterLimit {
        requested_words: u8,
        max_words: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastpathMessage {
    words: [usize; FASTPATH_MESSAGE_REGISTER_COUNT],
    word_count: u8,
}

impl FastpathMessage {
    pub fn from_trap_frame(
        trap_frame: &MachineTrapFrame,
        word_count: u8,
    ) -> Result<Self, FastpathMessageError> {
        if usize::from(word_count) > FASTPATH_MESSAGE_REGISTER_COUNT {
            return Err(FastpathMessageError::WordCountExceedsRegisterLimit {
                requested_words: word_count,
                max_words: FASTPATH_MESSAGE_REGISTER_COUNT,
            });
        }

        Ok(Self {
            words: [trap_frame.a0, trap_frame.a1, trap_frame.a2, trap_frame.a3],
            word_count,
        })
    }

    #[must_use]
    pub const fn word_count(self) -> u8 {
        self.word_count
    }

    #[must_use]
    pub const fn words(self) -> [usize; FASTPATH_MESSAGE_REGISTER_COUNT] {
        self.words
    }

    pub fn write_to_trap_frame(self, trap_frame: &mut MachineTrapFrame) {
        trap_frame.a0 = self.words[0];
        trap_frame.a1 = self.words[1];
        trap_frame.a2 = self.words[2];
        trap_frame.a3 = self.words[3];
        trap_frame.a4 = usize::from(self.word_count);
    }
}

#[cfg(test)]
mod tests {
    use super::{FastpathMessage, FastpathMessageError, FASTPATH_MESSAGE_REGISTER_COUNT};
    use crate::trap::MachineTrapFrame;

    #[test]
    fn extracts_message_words_from_argument_registers() {
        let trap_frame = MachineTrapFrame {
            a0: 11,
            a1: 22,
            a2: 33,
            a3: 44,
            ..MachineTrapFrame::default()
        };

        let message = match FastpathMessage::from_trap_frame(&trap_frame, 3) {
            Ok(message) => message,
            Err(error) => panic!("message extraction should succeed: {error:?}"),
        };

        assert_eq!(message.word_count(), 3);
        assert_eq!(message.words(), [11, 22, 33, 44]);
    }

    #[test]
    fn rejects_message_sizes_beyond_fastpath_register_budget() {
        let trap_frame = MachineTrapFrame::default();

        let error = match FastpathMessage::from_trap_frame(
            &trap_frame,
            (FASTPATH_MESSAGE_REGISTER_COUNT as u8).saturating_add(1),
        ) {
            Ok(_) => panic!("oversized fastpath message should be rejected"),
            Err(error) => error,
        };

        assert_eq!(
            error,
            FastpathMessageError::WordCountExceedsRegisterLimit {
                requested_words: 5,
                max_words: FASTPATH_MESSAGE_REGISTER_COUNT,
            }
        );
    }

    #[test]
    fn writes_message_words_back_to_argument_registers() {
        let trap_frame = MachineTrapFrame {
            a0: 1,
            a1: 2,
            a2: 3,
            a3: 4,
            ..MachineTrapFrame::default()
        };
        let message = match FastpathMessage::from_trap_frame(&trap_frame, 4) {
            Ok(message) => message,
            Err(error) => panic!("message extraction should succeed: {error:?}"),
        };
        let mut receiver_frame = MachineTrapFrame::default();

        message.write_to_trap_frame(&mut receiver_frame);

        assert_eq!(receiver_frame.a0, 1);
        assert_eq!(receiver_frame.a1, 2);
        assert_eq!(receiver_frame.a2, 3);
        assert_eq!(receiver_frame.a3, 4);
        assert_eq!(receiver_frame.a4, 4);
    }
}
