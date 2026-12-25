//! Counts what a live session uses.

use std::time::Duration;

use crate::budget::VoiceUsage;
use crate::usage::millis;

/// A common size of a text token. It matters only until the provider reports the real count.
const BYTES_PER_TOKEN: u64 = 4;

/// How many tokens a provider counts for one second of audio.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AudioTokens {
    pub(crate) input: u64,
    pub(crate) output: u64,
}

/// The numbers of the provider, and what the gateway measured since the last of them.
///
/// The measured part is an estimate that is there before the provider bills it. So a session cannot
/// run past its budget between two reports.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Tally {
    /// Set when the provider bills tokens for audio. It bills time without this.
    audio_tokens: Option<AudioTokens>,
    reported: VoiceUsage,
    /// The input of the last turn. A provider bills the whole conversation again in each turn.
    context: VoiceUsage,
    measured: VoiceUsage,
    /// What the provider already reported, while the measured part still has it too.
    settled: VoiceUsage,
    input_audio: Duration,
    output_audio: Duration,
    input_text: u64,
    output_text: u64,
}

impl Tally {
    pub(crate) fn in_tokens(audio_tokens: AudioTokens) -> Self {
        Self {
            audio_tokens: Some(audio_tokens),
            ..Self::default()
        }
    }

    pub(crate) fn traffic(&mut self, input_bytes: usize, output_bytes: usize) {
        self.reported.input_bytes += input_bytes as u64;
        self.reported.output_bytes += output_bytes as u64;
    }

    pub(crate) fn input_audio(&mut self, duration: Duration) {
        self.input_audio = self.input_audio.saturating_add(duration);
    }

    pub(crate) fn output_audio(&mut self, duration: Duration) {
        self.output_audio = self.output_audio.saturating_add(duration);
    }

    /// The provider has processed this much audio since the start of the session.
    pub(crate) fn processed_audio(&mut self, duration: Duration) {
        self.input_audio = self.input_audio.max(duration);
    }

    /// The audio and the text that the provider did not report yet.
    pub(crate) fn waiting(&mut self, (audio, text_bytes): (Duration, usize)) {
        self.input_audio = audio;
        self.output_text = text_bytes as u64;
    }

    /// The provider has the final length of the audio.
    pub(crate) fn final_audio(&mut self, duration: Duration) {
        self.input_audio = duration;
    }

    pub(crate) fn input_text(&mut self, bytes: usize) {
        self.input_text += bytes as u64;
    }

    pub(crate) fn output_text(&mut self, bytes: usize) {
        self.output_text += bytes as u64;
    }

    pub(crate) fn input_tokens(&mut self, tokens: u64) {
        self.measured.input_tokens += tokens;
    }

    pub(crate) fn characters(&mut self, characters: usize) {
        self.measured.tts_characters += characters as u64;
    }

    /// The model starts to answer, so the provider bills the conversation so far.
    pub(crate) fn start_turn(&mut self) {
        self.measured = self.measured.plus(self.context);
    }

    /// Replaces the measured part with the numbers of the provider.
    ///
    /// The measured part does not say which answer it belongs to. While others still run, it stays,
    /// less what the provider reported.
    pub(crate) fn report(&mut self, usage: VoiceUsage, others_run: bool) {
        self.reported = self.reported.plus(usage);
        self.context = VoiceUsage {
            input_tokens: usage.input_tokens,
            cache_read_tokens: usage.cache_read_tokens,
            cache_read_audio_tokens: usage.cache_read_audio_tokens,
            audio_input_tokens: usage.audio_input_tokens,
            ..VoiceUsage::default()
        };
        if others_run {
            self.settled = self.settled.plus(usage);
        } else {
            *self = Self {
                audio_tokens: self.audio_tokens,
                reported: self.reported,
                context: self.context,
                ..Self::default()
            };
        }
    }

    pub(crate) fn total(&self) -> VoiceUsage {
        let mut since = VoiceUsage {
            input_tokens: self.input_text.div_ceil(BYTES_PER_TOKEN),
            output_tokens: self.output_text.div_ceil(BYTES_PER_TOKEN),
            ..VoiceUsage::default()
        };
        match self.audio_tokens {
            Some(rate) => {
                since.audio_input_tokens = tokens(self.input_audio, rate.input);
                since.audio_output_tokens = tokens(self.output_audio, rate.output);
            }
            None => {
                since.audio_input_ms = millis(self.input_audio);
                since.audio_output_ms = millis(self.output_audio);
            }
        }
        self.reported
            .plus(self.measured.plus(since).minus(self.settled))
    }
}

fn tokens(audio: Duration, per_second: u64) -> u64 {
    let tokens = (audio.as_nanos() * u128::from(per_second)).div_ceil(1_000_000_000);
    u64::try_from(tokens).unwrap_or(u64::MAX)
}

/// The bill of a session.
#[derive(Debug, Clone, Default)]
pub(crate) struct Bill {
    pub(crate) main: Tally,
    /// OpenAI bills the transcript of the input audio as a request to a second model.
    pub(crate) transcription: Tally,
    pub(crate) transcription_model: Option<String>,
}

impl Bill {
    /// Whether the other bill has the same price.
    pub(crate) fn costs_the_same(&self, other: &Self) -> bool {
        self.main.total().costs_the_same(other.main.total())
            && (self.transcription.total()).costs_the_same(other.transcription.total())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RATE: AudioTokens = AudioTokens {
        input: 10,
        output: 20,
    };

    #[test]
    fn small_frames_do_not_round_up_one_by_one() {
        let mut tally = Tally::in_tokens(RATE);
        for _ in 0..50 {
            tally.input_audio(Duration::from_millis(20));
            tally.output_audio(Duration::from_millis(20));
            tally.output_text(1);
        }
        let total = tally.total();
        assert_eq!(total.audio_input_tokens, 10);
        assert_eq!(total.audio_output_tokens, 20);
        assert_eq!(total.output_tokens, 13);
        assert_eq!(total.audio_input_ms, 0);
    }

    #[test]
    fn a_report_replaces_the_estimate_and_keeps_the_traffic() {
        let mut tally = Tally::in_tokens(RATE);
        tally.traffic(7, 9);
        tally.input_audio(Duration::from_secs(60));
        tally.input_tokens(500);
        let usage = VoiceUsage {
            input_tokens: 5,
            audio_input_tokens: 40,
            audio_output_tokens: 80,
            ..VoiceUsage::default()
        };
        tally.report(usage, false);
        let expected = VoiceUsage {
            input_bytes: 7,
            output_bytes: 9,
            ..usage
        };
        assert_eq!(tally.total(), expected);
        // The next turn has the same input again, and no answer yet.
        tally.start_turn();
        assert_eq!(tally.total().input_tokens, 10);
        assert_eq!(tally.total().audio_input_tokens, 80);
        assert_eq!(tally.total().audio_output_tokens, 80);
    }

    #[test]
    fn a_report_keeps_the_estimate_of_the_answers_that_still_run() {
        let mut tally = Tally::in_tokens(RATE);
        tally.output_audio(Duration::from_secs(10));
        let usage = |audio_output_tokens| VoiceUsage {
            audio_output_tokens,
            ..VoiceUsage::default()
        };
        // One answer had 80 of the 200 tokens, so the other has 120 until its report.
        tally.report(usage(80), true);
        assert_eq!(tally.total(), usage(200));
        tally.output_audio(Duration::from_secs(1));
        assert_eq!(tally.total(), usage(220));
        tally.report(usage(130), false);
        assert_eq!(tally.total(), usage(210));
    }

    #[test]
    fn the_provider_can_only_raise_the_length_until_the_final_one() {
        let mut tally = Tally::default();
        tally.input_audio(Duration::from_secs(2));
        tally.processed_audio(Duration::from_secs(1));
        assert_eq!(tally.total().audio_input_ms, 2_000);
        tally.processed_audio(Duration::from_secs(3));
        assert_eq!(tally.total().audio_input_ms, 3_000);
        tally.final_audio(Duration::from_millis(2_500));
        assert_eq!(tally.total().audio_input_ms, 2_500);
    }
}
