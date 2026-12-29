//! A served connection's stream with limits on writing to the client (the same rule the platinum server uses).
use std::time::Duration;

/// A served connection's stream with limits on writing to the client: a write that makes no progress for `idle`, or any
/// write once the connection has been open for `total`, fails (and the connection ends), so a client that does not read
/// cannot hold a connection slot.
pub(crate) struct TimedIo<T> {
    inner: T,
    idle: Duration,
    /// When the connection must end.
    deadline: tokio::time::Instant,
    /// Armed while a write is waiting on the client; reset whenever a write makes progress.
    stalled: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<T> TimedIo<T> {
    pub(crate) fn new(inner: T, idle: Duration, total: Duration) -> Self {
        TimedIo {
            inner,
            idle,
            deadline: tokio::time::Instant::now() + total,
            stalled: None,
        }
    }

    /// Apply the limits to one poll of a write-side call: past the deadline it fails, a ready result disarms the idle
    /// timer, and a pending one arms it (and fails once it fires).
    fn limit<R>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        polled: std::task::Poll<std::io::Result<R>>,
    ) -> std::task::Poll<std::io::Result<R>> {
        use std::task::Poll;
        let timed_out =
            || std::io::Error::new(std::io::ErrorKind::TimedOut, "the client is not reading");
        if tokio::time::Instant::now() >= self.deadline {
            return Poll::Ready(Err(timed_out()));
        }
        match polled {
            Poll::Ready(r) => {
                self.stalled = None;
                Poll::Ready(r)
            }
            Poll::Pending => {
                let idle = self.idle;
                let deadline = self.deadline;
                let timer = self.stalled.get_or_insert_with(|| {
                    let until = (tokio::time::Instant::now() + idle).min(deadline);
                    Box::pin(tokio::time::sleep_until(until))
                });
                match std::future::Future::poll(timer.as_mut(), cx) {
                    Poll::Ready(()) => Poll::Ready(Err(timed_out())),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for TimedIo<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for TimedIo<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        self.limit(cx, polled)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_flush(cx);
        self.limit(cx, polled)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A client that does not read cannot hold a connection: a write that makes no progress for the idle limit fails, and so
/// does any write once the connection has been open for the total limit, however slowly the client keeps reading.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod write_limit_tests {
    use super::TimedIo;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn wd1_a_write_the_client_never_reads_fails_after_the_idle_limit() {
        let (server, _client) = tokio::io::duplex(16);
        let mut io = TimedIo::new(server, Duration::from_millis(300), Duration::from_secs(60));
        let r = tokio::time::timeout(Duration::from_secs(3), io.write_all(&[0u8; 64])).await;
        assert!(
            matches!(r, Ok(Err(ref e)) if e.kind() == std::io::ErrorKind::TimedOut),
            "a stalled write did not fail with a timeout: {r:?}"
        );
    }

    #[tokio::test]
    async fn wd2_a_client_that_reads_a_byte_at_a_time_is_cut_off_at_the_total_limit() {
        let (server, mut client) = tokio::io::duplex(1);
        let reader = tokio::spawn(async move {
            let mut b = [0u8; 1];
            while client.read(&mut b).await.is_ok_and(|n| n > 0) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let mut io = TimedIo::new(server, Duration::from_secs(60), Duration::from_millis(500));
        let r = tokio::time::timeout(Duration::from_secs(3), io.write_all(&[0u8; 200])).await;
        reader.abort();
        assert!(
            matches!(r, Ok(Err(ref e)) if e.kind() == std::io::ErrorKind::TimedOut),
            "a slow reader kept the connection past the total limit: {r:?}"
        );
    }

    #[tokio::test]
    async fn wd3_a_client_that_reads_promptly_gets_the_whole_response() {
        let (server, mut client) = tokio::io::duplex(64);
        let reader = tokio::spawn(async move {
            let mut all = Vec::new();
            client.read_to_end(&mut all).await.unwrap();
            all.len()
        });
        let mut io = TimedIo::new(server, Duration::from_secs(5), Duration::from_secs(30));
        io.write_all(&[7u8; 100_000]).await.unwrap();
        io.shutdown().await.unwrap();
        drop(io);
        assert_eq!(reader.await.unwrap(), 100_000);
    }
}
