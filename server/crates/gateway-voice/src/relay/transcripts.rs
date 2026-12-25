//! The input audio of an OpenAI session that waits for its transcript.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

/// Knows which audio belongs to which item. So the report for one item does not remove the estimate
/// for the others, which the provider still transcribes.
///
/// A place is the length of the audio before it, counted from the start of the session.
#[derive(Debug, Default)]
pub(super) struct Transcripts {
    appended: Duration,
    /// The audio before this place belongs to an item, or is not in the buffer any more.
    assigned: Duration,
    /// Where the client asked for a commit. The upstream answers in the same order.
    commits: VecDeque<Duration>,
    clears: VecDeque<Duration>,
    /// Where the upstream heard the end of a sentence. It commits without the client then.
    speech_end: Option<Duration>,
    items: HashMap<String, Item>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Item {
    audio: Duration,
    text_bytes: usize,
}

impl Transcripts {
    pub(super) fn append(&mut self, audio: Duration) {
        self.appended = self.appended.saturating_add(audio);
    }

    pub(super) fn ask_commit(&mut self) {
        self.commits.push_back(self.appended);
    }

    pub(super) fn ask_clear(&mut self) {
        self.clears.push_back(self.appended);
    }

    pub(super) fn speech_stopped(&mut self, end: Option<Duration>) {
        self.speech_end = end;
    }

    pub(super) fn committed(&mut self, item: &str, is_transcribed: bool) {
        let end = self.commits.pop_front().or(self.speech_end.take());
        let audio = self.assign(end);
        if is_transcribed {
            self.items.entry(item.to_string()).or_default().audio += audio;
        }
    }

    pub(super) fn cleared(&mut self) {
        let end = self.clears.pop_front();
        self.assign(end);
    }

    /// Takes the audio up to a place out of the buffer, or all of it.
    fn assign(&mut self, end: Option<Duration>) -> Duration {
        let end = end.unwrap_or(self.appended);
        let end = end.clamp(self.assigned, self.appended);
        end - std::mem::replace(&mut self.assigned, end)
    }

    pub(super) fn text(&mut self, item: &str, bytes: usize) {
        self.items.entry(item.to_string()).or_default().text_bytes += bytes;
    }

    /// The upstream reported an item. `audio` is the length in the report.
    pub(super) fn reported(&mut self, item: &str, audio: Duration) {
        let known = self.items.remove(item).unwrap_or_default();
        if !known.audio.is_zero() {
            return;
        }
        // The upstream did not say which audio it committed for this item.
        if self.commits.len() + self.items.len() > 1 {
            self.assign(Some(self.assigned.saturating_add(audio)));
        } else {
            let end = self.commits.pop_front();
            self.assign(end);
        }
    }

    pub(super) fn failed(&mut self, item: &str) {
        self.items.remove(item);
    }

    /// The audio and the text without a report. The audio in the buffer counts only when the
    /// session transcribes.
    pub(super) fn waiting(&self, transcribes: bool) -> (Duration, usize) {
        let buffered = match transcribes {
            true => self.appended - self.assigned,
            false => Duration::ZERO,
        };
        self.items
            .values()
            .fold((buffered, 0), |(audio, text), item| {
                (audio.saturating_add(item.audio), text + item.text_bytes)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn s(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    #[test]
    fn a_report_removes_its_own_item_only() {
        let mut transcripts = Transcripts::default();
        for seconds in [3, 1] {
            transcripts.append(s(seconds));
            transcripts.ask_commit();
        }
        transcripts.append(s(5));
        transcripts.committed("a", true);
        transcripts.committed("b", true);
        transcripts.text("a", 7);
        assert_eq!(transcripts.waiting(true), (s(9), 7));
        transcripts.reported("b", s(1));
        assert_eq!(transcripts.waiting(true), (s(8), 7));
        transcripts.reported("a", s(3));
        assert_eq!(transcripts.waiting(true), (s(5), 0));
        assert_eq!(transcripts.waiting(false), (s(0), 0));
    }

    #[test]
    fn the_upstream_can_commit_by_itself() {
        let mut transcripts = Transcripts::default();
        transcripts.append(s(10));
        transcripts.speech_stopped(Some(s(6)));
        transcripts.append(s(1));
        transcripts.committed("a", true);
        transcripts.reported("a", s(4));
        assert_eq!(transcripts.waiting(true).0, s(5));
        // The place can be wrong, but never outside of the audio.
        for end in [s(2), s(99)] {
            transcripts.speech_stopped(Some(end));
            transcripts.committed("b", true);
        }
        assert_eq!(transcripts.waiting(true).0, s(5));
        transcripts.failed("b");
        assert_eq!(transcripts.waiting(true).0, s(0));
    }

    #[test]
    fn an_upstream_that_names_no_items_cannot_remove_others() {
        let mut transcripts = Transcripts::default();
        for seconds in [3, 1] {
            transcripts.append(s(seconds));
            transcripts.ask_commit();
        }
        transcripts.reported("b", s(1));
        assert_eq!(transcripts.waiting(true).0, s(3));
    }

    #[test]
    fn a_cleared_buffer_has_no_transcript() {
        let mut transcripts = Transcripts::default();
        transcripts.append(s(3));
        transcripts.ask_clear();
        transcripts.append(s(2));
        assert_eq!(transcripts.waiting(true).0, s(5));
        transcripts.cleared();
        assert_eq!(transcripts.waiting(true).0, s(2));
    }
}
