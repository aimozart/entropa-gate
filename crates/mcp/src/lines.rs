//! Bounded line reader for the stdio edge. MCP stdio is newline-delimited, so a request is one
//! line. This copies stdin to the protocol layer line by line, but never buffers more than
//! `max_line_bytes` of one line: an over-long line is dropped and replaced by a small request that
//! the protocol layer answers with an error naming `entropa/request_too_large`, so memory stays
//! bounded and the server keeps working.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Notify;

/// Largest accepted request line: 1 MiB.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// The most requests passed on and not yet answered.
pub const MAX_IN_FLIGHT: usize = 32;

/// How long a request waits for a free place. After that the oldest place is given up to it, so no place is held for good;
/// with no answers at all, one request per wait still goes through.
const MAX_WAIT: Duration = Duration::from_secs(1);

/// The pause after each cancel. A cancelled request's place comes back at once, but the protocol library still holds its
/// work for a moment, so cancels must not let requests in faster than that work is cleared.
const CANCEL_PAUSE: Duration = Duration::from_millis(2);

/// The places for requests in flight, each held under its request's id. The line pump takes one per request; it comes back
/// when [`Paced`] writes the answer under that id, or when the client cancels the request.
#[derive(Default)]
pub struct Places {
    state: Mutex<State>,
    freed: Notify,
}

#[derive(Default)]
struct State {
    /// The ids of the requests holding a place, oldest first (an id repeated by the client is here once per request).
    held: VecDeque<String>,
    /// The last write to the client is still waiting.
    blocked: bool,
}

/// New, empty places.
pub fn places() -> Arc<Places> {
    Arc::new(Places::default())
}

impl Places {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait for a free place and hold it under `id`.
    async fn take(&self, id: String) {
        let waited = tokio::time::timeout(MAX_WAIT, async {
            while self.state().held.len() >= MAX_IN_FLIGHT {
                self.freed.notified().await;
            }
        })
        .await;
        let mut state = self.state();
        if waited.is_err() && state.held.len() >= MAX_IN_FLIGHT {
            state.held.pop_front();
        }
        state.held.push_back(id);
    }

    /// Give back what is held under `id`: the protocol library sends at most one answer for an id, and none after a cancel.
    fn release(state: &mut State, id: &str) {
        state.held.retain(|held| held != id);
    }

    /// The client cancelled `id`. While a write to the client is waiting this gives nothing back: the answer may already
    /// be queued behind it, and a client that does not read must not make more of those by cancelling.
    fn cancelled(&self, id: &str) {
        let mut state = self.state();
        if !state.blocked {
            Places::release(&mut state, id);
            self.freed.notify_one();
        }
    }

    /// A line was written to the client. An answer gives back its id's places; an error answer without an id gives back
    /// the oldest one; a request or notification of the server's own gives back nothing.
    fn answered(&self, line: &[u8]) {
        let Ok(head) = serde_json::from_slice::<Head>(line) else {
            return;
        };
        if head.method.is_some() {
            return;
        }
        let mut state = self.state();
        match head.id {
            Some(id) => Places::release(&mut state, &id.to_string()),
            None => {
                state.held.pop_front();
            }
        }
        self.freed.notify_one();
    }
}

/// Take a place if `line` is a request (it has a method and an id), or give one back if it cancels a request.
async fn take_place(places: Option<&Places>, line: &[u8]) {
    let Some(places) = places else { return };
    let Ok(head) = serde_json::from_slice::<Head>(line) else {
        return;
    };
    match (head.id, head.method) {
        (Some(id), Some(_)) => places.take(id.to_string()).await,
        (None, Some(method)) if method == "notifications/cancelled" => {
            if let Ok(cancel) = serde_json::from_slice::<Cancel>(line) {
                places.cancelled(&cancel.params.request_id.to_string());
                tokio::time::sleep(CANCEL_PAUSE).await;
            }
        }
        _ => {}
    }
}

/// The server's output: each answer written gives its request's place back.
pub struct Paced<W> {
    inner: W,
    places: Arc<Places>,
    /// The part of the current line written so far.
    line: Vec<u8>,
}

impl<W> Paced<W> {
    /// `inner`, giving back places of `places` as answers are written to it.
    pub fn new(inner: W, places: Arc<Places>) -> Paced<W> {
        Paced {
            inner,
            places,
            line: Vec::new(),
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Paced<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let written = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.places.state().blocked = written.is_pending();
        if let Poll::Ready(Ok(n)) = written {
            for part in buf[..n].split_inclusive(|b| *b == b'\n') {
                self.line.extend_from_slice(part);
                if part.ends_with(b"\n") {
                    self.places.answered(&self.line);
                    self.line = Vec::new();
                }
            }
        }
        written
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let flushed = Pin::new(&mut self.inner).poll_flush(cx);
        self.places.state().blocked = flushed.is_pending();
        flushed
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// An oversize stand-in as the tests compare it, with a fixed word for the id.
#[cfg(test)]
const REPLACEMENT: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":\"request_too_large\",\"method\":\"entropa/request_too_large\"}\n";

/// An id of our own for a stand-in request, used once. The process number and start time keep it apart from any id a
/// client picks beforehand.
fn own_id() -> String {
    static START: OnceLock<u128> = OnceLock::new();
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let start = *START.get_or_init(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    });
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("entropa-{}-{start}-{n}", std::process::id())
}

/// The request that stands in for a line over the size limit.
fn oversize() -> Vec<u8> {
    let id = own_id();
    format!("{{\"jsonrpc\":\"2.0\",\"id\":\"{id}\",\"method\":\"entropa/request_too_large\"}}\n")
        .into_bytes()
}

/// The `id` and `method` of a line, read without judging the rest of it.
#[derive(serde::Deserialize)]
struct Head {
    id: Option<serde_json::Value>,
    method: Option<serde_json::Value>,
}

/// The request a `notifications/cancelled` line names.
#[derive(serde::Deserialize)]
struct Cancel {
    params: CancelParams,
}

#[derive(serde::Deserialize)]
struct CancelParams {
    #[serde(rename = "requestId")]
    request_id: serde_json::Value,
}

/// The request that stands in for a line the protocol layer could not read, under the line's own id when that much can be
/// read. `None` for a line to pass on as it is: a readable one, a blank one, or a notification (it has no id to answer).
fn unreadable(line: &[u8]) -> Option<Vec<u8>> {
    if line.iter().all(u8::is_ascii_whitespace)
        || serde_json::from_slice::<serde_json::Value>(line).is_ok()
    {
        return None;
    }
    // only a line that sets out to be a request object is answered; anything else goes on as before
    if line.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    let id = match serde_json::from_slice::<Head>(line) {
        Ok(Head { id: None, .. }) => return None,
        Ok(Head { id: Some(id), .. }) if id.is_string() || id.is_number() => id,
        _ => serde_json::Value::from(own_id()),
    };
    let request =
        format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"entropa/unreadable_request\"}}\n");
    Some(request.into_bytes())
}

/// Write one complete request line, or what stands in for it.
async fn forward<W: AsyncWrite + Unpin>(
    output: &mut W,
    line: &mut Vec<u8>,
    places: Option<&Places>,
) -> std::io::Result<()> {
    if let Some(stand_in) = unreadable(line) {
        take_place(places, &stand_in).await;
        return output.write_all(&stand_in).await;
    }
    take_place(places, line).await;
    line.push(b'\n');
    output.write_all(line).await
}

/// Copy `input` to `output` line by line, replacing any line longer than `max_line_bytes` (and any line that cannot be
/// read as JSON).
/// Returns when `input` ends (the caller then drops `output`, which ends the protocol session).
pub async fn pump_bounded<R, W>(input: R, output: W, max_line_bytes: usize) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    pump(input, output, max_line_bytes, None).await
}

/// [`pump_bounded`], passing requests on no faster than they are answered (see [`Paced`]).
pub async fn pump_paced<R, W>(
    input: R,
    output: W,
    max_line_bytes: usize,
    places: Arc<Places>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    pump(input, output, max_line_bytes, Some(&places)).await
}

async fn pump<R, W>(
    input: R,
    mut output: W,
    max_line_bytes: usize,
    places: Option<&Places>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::with_capacity(8 * 1024, input);
    let mut line: Vec<u8> = Vec::new();
    let mut too_long = false;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            // end of input: flush a final line that had no trailing newline
            if too_long {
                let stand_in = oversize();
                take_place(places, &stand_in).await;
                output.write_all(&stand_in).await?;
            } else if !line.is_empty() {
                forward(&mut output, &mut line, places).await?;
            }
            output.flush().await?;
            return Ok(());
        }
        let (take, found_newline) = match chunk.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if !too_long {
            let body = if found_newline { take - 1 } else { take };
            if line.len() + body > max_line_bytes {
                too_long = true;
                line.clear();
            } else {
                line.extend_from_slice(&chunk[..body]);
            }
        }
        reader.consume(take);
        if found_newline {
            if too_long {
                let stand_in = oversize();
                take_place(places, &stand_in).await;
                output.write_all(&stand_in).await?;
            } else {
                forward(&mut output, &mut line, places).await?;
            }
            output.flush().await?;
            line.clear();
            too_long = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn run(input: &[u8], max: usize) -> Vec<u8> {
        let mut out = Vec::new();
        pump_bounded(input, &mut out, max).await.unwrap();
        plain(&out)
    }

    /// `out` with each stand-in that carries an id of our own written as [`REPLACEMENT`], so the bytes can be compared.
    fn plain(out: &[u8]) -> Vec<u8> {
        out.split_inclusive(|b| *b == b'\n')
            .flat_map(|line| {
                let ours = line.starts_with(b"{\"jsonrpc\":\"2.0\",\"id\":\"entropa-")
                    && line.ends_with(b"\"method\":\"entropa/request_too_large\"}\n");
                if ours {
                    REPLACEMENT
                } else {
                    line
                }
            })
            .copied()
            .collect()
    }

    async fn holding(ids: &[&str]) -> Arc<Places> {
        let places = places();
        for id in ids {
            places.take((*id).to_string()).await;
        }
        places
    }

    #[tokio::test]
    async fn a_cancelled_place_comes_back_once() {
        let places = holding(&["1", "2"]).await;
        places.cancelled("1");
        places.answered(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n");
        assert_eq!(places.state().held, ["2"]);
    }

    #[tokio::test]
    async fn a_cancel_gives_nothing_back_while_the_client_is_not_reading() {
        let places = holding(&["1"]).await;
        places.state().blocked = true;
        places.cancelled("1");
        assert_eq!(places.state().held, ["1"]);
    }

    #[tokio::test]
    async fn a_number_and_a_string_id_are_different_and_server_messages_give_nothing_back() {
        let places = holding(&["7", "\"7\""]).await;
        places.answered(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
        places.answered(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n");
        places.cancelled("7");
        assert_eq!(places.state().held, ["\"7\""]);
    }

    #[tokio::test]
    async fn short_lines_pass_through_unchanged() {
        assert_eq!(run(b"abc\ndef\n", 10).await, b"abc\ndef\n");
    }

    #[tokio::test]
    async fn a_line_of_exactly_the_limit_passes_and_one_more_byte_is_replaced() {
        assert_eq!(run(b"12345\n", 5).await, b"12345\n");
        assert_eq!(
            run(b"123456\nok\n", 5).await,
            [REPLACEMENT, b"ok\n"].concat()
        );
    }

    #[tokio::test]
    async fn a_final_line_without_a_newline_is_flushed_with_one() {
        assert_eq!(run(b"abc", 10).await, b"abc\n");
        assert_eq!(run(b"abcdefghijkl", 5).await, REPLACEMENT);
    }

    #[tokio::test]
    async fn memory_stays_bounded_for_a_huge_line() {
        let huge = vec![b'x'; 5 * 1024 * 1024];
        let mut input = huge;
        input.extend_from_slice(b"\nnext\n");
        assert_eq!(run(&input, 1024).await, [REPLACEMENT, b"next\n"].concat());
    }
}
