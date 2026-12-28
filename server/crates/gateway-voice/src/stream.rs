//! HTTP bodies: requests from the client, and answers that the gateway measures while they stream.

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, Request};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use futures_util::stream;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::audio::AudioClock;
use crate::budget::{Account, VoiceBill, VoiceReport, VoiceUsage};
use crate::error::VoiceError;
use crate::gateway::Caller;
use crate::upstream::Upstream;
use crate::usage::{self, millis, Kind};
use gateway_core::DrainController;

/// Reads a request body. A client that sends it slowly would keep its slot for any time without the
/// limit.
pub(crate) async fn in_time<T>(
    limit: Duration,
    body: impl Future<Output = Result<T, VoiceError>>,
) -> Result<T, VoiceError> {
    timeout(limit, body)
        .await
        .unwrap_or(Err(VoiceError::SlowRequest))
}

pub(crate) async fn read_json<T: DeserializeOwned>(
    request: Request,
    limit: Duration,
) -> Result<T, VoiceError> {
    let body = in_time(limit, async {
        Bytes::from_request(request, &())
            .await
            .map_err(|rejection| body_error(rejection.status(), rejection.body_text()))
    })
    .await?;
    serde_json::from_slice(&body)
        .map_err(|error| VoiceError::invalid(format!("invalid JSON body: {error}")))
}

pub(crate) fn body_error(status: StatusCode, message: String) -> VoiceError {
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        VoiceError::TooLarge
    } else {
        VoiceError::InvalidRequest(message)
    }
}

pub(crate) fn respond(content_type: HeaderValue, body: impl Into<Body>) -> Response {
    let mut response = Response::new(body.into());
    response.headers_mut().insert(CONTENT_TYPE, content_type);
    response
}

/// The report for a request that the provider served.
pub(crate) fn served(usage: VoiceUsage) -> VoiceReport {
    VoiceReport {
        bill: VoiceBill::Usage(usage),
        status_code: Some(200),
        failed: Some(false),
    }
}

/// Measures the chunks of an answer.
pub(crate) enum Scanner {
    Audio(AudioClock),
    Events(EventScanner),
}

impl Scanner {
    /// Returns the bytes that can go to the client now, and adds what they contain to `usage`.
    fn push(&mut self, chunk: Bytes, usage: &mut VoiceUsage) -> Result<Bytes, VoiceError> {
        usage.output_bytes += chunk.len() as u64;
        match self {
            Self::Audio(clock) => {
                clock.push(&chunk);
                usage.audio_output_ms = millis(clock.elapsed().unwrap_or_default());
                Ok(chunk)
            }
            Self::Events(events) => events.push(&chunk, usage),
        }
    }

    /// Returns the last bytes, when the answer ends without a line break.
    fn finish(&mut self, usage: &mut VoiceUsage) -> Bytes {
        match self {
            Self::Audio(_) => Bytes::new(),
            Self::Events(events) => {
                let rest = std::mem::take(&mut events.pending);
                events.measure(&rest, usage);
                rest.into()
            }
        }
    }
}

/// Reads server-sent events of the OpenAI speech and transcription APIs.
///
/// It holds back an incomplete line, so that no event leaves before the gateway measured it.
pub(crate) struct EventScanner {
    pending: Vec<u8>,
    max_line_bytes: usize,
    clock: AudioClock,
    kinds: (Kind, Kind),
}

impl EventScanner {
    /// `kinds` are the main kinds of the input and output tokens.
    pub(crate) fn new(clock: AudioClock, kinds: (Kind, Kind), max_line_bytes: usize) -> Self {
        Self {
            pending: Vec::new(),
            max_line_bytes,
            clock,
            kinds,
        }
    }

    fn push(&mut self, chunk: &[u8], usage: &mut VoiceUsage) -> Result<Bytes, VoiceError> {
        let end = chunk.iter().rposition(|&byte| byte == b'\n');
        let (ready, rest) = chunk.split_at(end.map_or(0, |at| at + 1));
        let mut lines = Vec::new();
        if !ready.is_empty() {
            lines = std::mem::take(&mut self.pending);
            lines.extend_from_slice(ready);
        }
        if self.pending.len() + rest.len() > self.max_line_bytes {
            return Err(VoiceError::upstream(
                "an event of the upstream is too large",
            ));
        }
        self.pending.extend_from_slice(rest);
        self.measure(&lines, usage);
        Ok(lines.into())
    }

    fn measure(&mut self, lines: &[u8], usage: &mut VoiceUsage) {
        for line in lines.split(|&byte| byte == b'\n') {
            let Some(data) = line.strip_prefix(b"data:") else {
                continue;
            };
            let Ok(event) = serde_json::from_slice::<Value>(data) else {
                continue;
            };
            if let Some(audio) = event["audio"].as_str() {
                self.clock.push(&STANDARD.decode(audio).unwrap_or_default());
                usage.audio_output_ms = millis(self.clock.elapsed().unwrap_or_default());
            }
            let (input, output) = self.kinds;
            if let Some(report) = usage::openai(&event["usage"], input, output) {
                add_report(usage, report);
            }
        }
    }
}

/// Adds the numbers of the provider. A duration replaces the one that the gateway measured.
pub(crate) fn add_report(usage: &mut VoiceUsage, report: VoiceUsage) {
    if report.audio_input_ms > 0 {
        usage.audio_input_ms = 0;
    }
    *usage = usage.plus(report);
}

/// An answer that streams to the client.
pub(crate) struct Job {
    pub(crate) caller: Caller,
    pub(crate) upstream: Arc<Upstream>,
    pub(crate) account: Account,
    /// What the request used before the first byte of the answer.
    pub(crate) usage: VoiceUsage,
    pub(crate) scanner: Scanner,
    /// Longest wait for a client that does not read.
    pub(crate) idle_timeout: Duration,
    pub(crate) drain: DrainController,
}

impl Job {
    /// Streams the answer. Each part passes the budget first.
    ///
    /// A task of its own reads the upstream, so that the use counts when the client goes away.
    pub(crate) fn body(mut self, mut answer: reqwest::Response) -> Body {
        let (sender, receiver) = mpsc::channel(1);
        let terminal_error = Arc::new(Mutex::new(None));
        let terminal_error_tx = Arc::clone(&terminal_error);
        tokio::spawn(async move {
            if let Err(error) = self.forward(&mut answer, &sender).await {
                tracing::warn!(
                    app = %self.caller.attribution.app_name,
                    code = error.classify().1,
                    "a voice answer stopped early"
                );
                // An error cuts the connection, so the client cannot take a part for the whole.
                // Store it outside the bounded data channel so settlement never waits on client
                // reads and a resumed client always sees the error instead of a clean EOF.
                let cut = io::Error::other(error.to_string());
                *terminal_error_tx
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(cut);
            }
            // The client does not wait for the ledger.
            drop(sender);
            self.account.settle(served(self.usage)).await;
            drop(self.caller);
        });
        Body::from_stream(stream::unfold(
            (receiver, Some(terminal_error)),
            |(mut receiver, terminal_error)| async move {
                if let Some(part) = receiver.recv().await {
                    return Some((part, (receiver, terminal_error)));
                }
                let err = terminal_error
                    .and_then(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).take());
                err.map(|err| (Err(err), (receiver, None)))
            },
        ))
    }

    async fn forward(
        &mut self,
        answer: &mut reqwest::Response,
        client: &mpsc::Sender<io::Result<Bytes>>,
    ) -> Result<(), VoiceError> {
        let mut held = Vec::new();
        let mut is_error = false;
        loop {
            let chunk = tokio::select! {
                biased;
                () = self.drain.wait_for_stopped() => {
                    return Err(VoiceError::Draining {
                        retry_after_secs: 0,
                    });
                }
                () = client.closed() => return Ok(()),
                chunk = answer.chunk() => chunk.map_err(|error| self.upstream.transport(&error))?,
            };
            let ended = chunk.is_none();
            let part = match chunk {
                Some(chunk) => self.scanner.push(chunk, &mut self.usage)?,
                None => self.scanner.finish(&mut self.usage),
            };
            let part = match self.scanner {
                Scanner::Audio(_) => part,
                // The scanner returns complete lines.
                Scanner::Events(_) => self.upstream.hide_errors_in_events(part, &mut is_error),
            };
            self.account.cover(self.usage).await?;
            held.extend_from_slice(&part);
            let part = self.upstream.clean_part(&mut held, ended);
            if !part.is_empty() {
                let ct = answer
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok());
                self.account.record_raw_response_chunk(ct, &part);
                tokio::select! {
                    biased;
                    () = self.drain.wait_for_stopped() => {
                        return Err(VoiceError::Draining {
                            retry_after_secs: 0,
                        });
                    }
                    sent = timeout(self.idle_timeout, client.send(Ok(part.into()))) => {
                        match sent {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => return Ok(()),
                            Err(_) => return Err(VoiceError::invalid("the client does not read")),
                        }
                    }
                }
            }
            if ended {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::RawAudio;

    fn scanner() -> EventScanner {
        let clock = AudioClock::raw(RawAudio::pcm16(24_000));
        EventScanner::new(clock, (Kind::Text, Kind::Audio), 1_000)
    }

    #[test]
    fn events_are_measured_before_they_leave() {
        let audio = STANDARD.encode([0u8; 480]);
        let stream = format!(
            "event: x\ndata: {{\"type\":\"speech.audio.delta\",\"audio\":\"{audio}\"}}\n\n\
             data: {{\"type\":\"speech.audio.done\",\"usage\":{{\"input_tokens\":3,\"output_tokens\":9}}}}"
        );
        for size in [1, 7, 64, stream.len()] {
            let mut scanner = Scanner::Events(scanner());
            let mut usage = VoiceUsage::default();
            let mut forwarded = Vec::new();
            for chunk in stream.as_bytes().chunks(size) {
                let chunk = Bytes::copy_from_slice(chunk);
                forwarded.extend_from_slice(&scanner.push(chunk, &mut usage).unwrap());
            }
            forwarded.extend_from_slice(&scanner.finish(&mut usage));
            assert_eq!(forwarded, stream.as_bytes(), "chunk size {size}");
            let expected = VoiceUsage {
                input_tokens: 3,
                audio_output_tokens: 9,
                audio_output_ms: 10,
                output_bytes: stream.len() as u64,
                ..VoiceUsage::default()
            };
            assert_eq!(usage, expected);
        }
    }

    #[test]
    fn a_line_without_an_end_is_bounded() {
        let mut scanner = scanner();
        let mut usage = VoiceUsage::default();
        assert!(scanner.push(&[b'a'; 900], &mut usage).is_ok());
        assert!(scanner.push(&[b'a'; 101], &mut usage).is_err());
    }
}
