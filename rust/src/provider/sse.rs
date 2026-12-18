//! Server-sent events decoding.
//!
//! Model providers stream over SSE with small but important variations: CRLF
//! line endings, comments used as keep-alives, multi-line `data:` payloads,
//! JSON split across network reads, and non-standard `event:` naming. The
//! decoder here is byte-oriented and incremental, so a chunk boundary inside a
//! UTF-8 sequence or inside a JSON object cannot corrupt the stream.

/// One decoded SSE event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// `event:` field, empty when the stream uses only `data:`.
    pub event: String,
    /// Concatenated `data:` lines.
    pub data: String,
    /// `id:` field, if present.
    pub id: Option<String>,
}

/// Bounded incremental decoder.
///
/// `max_event_bytes` caps a single event so a misbehaving server cannot grow
/// the buffer without bound; exceeding it is reported as a protocol error by
/// the caller through [`SseDecoder::overflowed`].
pub struct SseDecoder {
    buffer: Vec<u8>,
    data: Vec<String>,
    event: String,
    id: Option<String>,
    max_event_bytes: usize,
    overflowed: bool,
}

impl SseDecoder {
    /// Create a decoder with a 4 MiB per-event ceiling.
    pub fn new() -> Self {
        Self::with_limit(4 * 1024 * 1024)
    }

    /// Create a decoder with an explicit per-event ceiling.
    pub fn with_limit(max_event_bytes: usize) -> Self {
        SseDecoder {
            buffer: Vec::new(),
            data: Vec::new(),
            event: String::new(),
            id: None,
            max_event_bytes,
            overflowed: false,
        }
    }

    /// Whether the event size ceiling was exceeded.
    pub fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// Feed bytes and return every event completed by them.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        self.buffer.extend_from_slice(chunk);
        let mut events = Vec::new();
        loop {
            let newline = match self.buffer.iter().position(|byte| *byte == b'\n') {
                Some(index) => index,
                None => {
                    if self.buffer.len() > self.max_event_bytes {
                        self.overflowed = true;
                        self.buffer.clear();
                        self.reset_event();
                    }
                    break;
                }
            };
            let mut line: Vec<u8> = self.buffer.drain(..=newline).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            self.handle_line(&line, &mut events);
        }
        events
    }

    /// Flush a trailing event that was not terminated by a blank line.
    pub fn finish(&mut self) -> Option<SseEvent> {
        if !self.buffer.is_empty() {
            let mut carry = std::mem::take(&mut self.buffer);
            carry.push(b'\n');
            let _ = self.push(&carry);
        }
        self.flush()
    }

    /// Emit the currently accumulated event, if it has data.
    pub fn flush(&mut self) -> Option<SseEvent> {
        if self.data.is_empty() && self.event.is_empty() {
            return None;
        }
        let event = SseEvent {
            event: std::mem::take(&mut self.event),
            data: self.data.join("\n"),
            id: self.id.take(),
        };
        self.data.clear();
        Some(event)
    }

    fn reset_event(&mut self) {
        self.data.clear();
        self.event.clear();
        self.id = None;
    }

    fn handle_line(&mut self, line: &[u8], events: &mut Vec<SseEvent>) {
        if line.is_empty() {
            if let Some(event) = self.flush() {
                events.push(event);
            }
            return;
        }
        if line[0] == b':' {
            // Comment / keep-alive.
            return;
        }
        let text = match std::str::from_utf8(line) {
            Ok(text) => text,
            Err(_) => return,
        };
        let (field, value) = match text.split_once(':') {
            Some((field, rest)) => (field, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (text, ""),
        };
        match field {
            "data" => {
                if self.data.len() + value.len() > self.max_event_bytes {
                    self.overflowed = true;
                    self.reset_event();
                    return;
                }
                self.data.push(value.to_string());
            }
            "event" => self.event = value.to_string(),
            "id" => self.id = Some(value.to_string()),
            "retry" => {
                // Reconnection hints are not used: the harness controls retries.
            }
            _ => {
                // Unknown fields are ignored per the SSE specification.
            }
        }
    }
}

impl Default for SseDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(decoder: &mut SseDecoder, chunks: &[&str]) -> Vec<SseEvent> {
        let mut out = Vec::new();
        for chunk in chunks {
            out.extend(decoder.push(chunk.as_bytes()));
        }
        out
    }

    #[test]
    fn decodes_simple_events() {
        let mut decoder = SseDecoder::new();
        let events = collect(
            &mut decoder,
            &["data: {\"a\":1}\n\n", "data: {\"b\":2}\n\n"],
        );
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].data, "{\"a\":1}");
        assert_eq!(events[1].data, "{\"b\":2}");
    }

    #[test]
    fn joins_multiline_data_and_reads_event_and_id() {
        let mut decoder = SseDecoder::new();
        let events = collect(
            &mut decoder,
            &["event: message_start\nid: 7\ndata: line one\ndata: line two\n\n"],
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event, "message_start");
        assert_eq!(events[0].id.as_deref(), Some("7"));
        assert_eq!(events[0].data, "line one\nline two");
    }

    #[test]
    fn chunk_boundaries_do_not_split_events_incorrectly() {
        let mut decoder = SseDecoder::new();
        let events = collect(
            &mut decoder,
            &["da", "ta: {\"tex", "t\":\"hé", "llo\"}", "\n", "\n"],
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "{\"text\":\"héllo\"}");
    }

    #[test]
    fn handles_crlf_and_comments() {
        let mut decoder = SseDecoder::new();
        let events = collect(&mut decoder, &[": keep-alive\r\n", "data: ok\r\n", "\r\n"]);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "ok");
    }

    #[test]
    fn data_without_space_after_colon_is_preserved() {
        let mut decoder = SseDecoder::new();
        let events = collect(&mut decoder, &["data:{\"x\":1}\n\n"]);
        assert_eq!(events[0].data, "{\"x\":1}");
    }

    #[test]
    fn finish_flushes_unterminated_event() {
        let mut decoder = SseDecoder::new();
        assert!(decoder.push(b"data: tail").is_empty());
        let last = decoder.finish().expect("event");
        assert_eq!(last.data, "tail");
    }

    #[test]
    fn oversize_event_is_flagged_and_dropped() {
        let mut decoder = SseDecoder::with_limit(16);
        let events = decoder.push(b"data: 0123456789012345678901234567890\n\n");
        assert!(events.is_empty());
        assert!(decoder.overflowed());
    }

    #[test]
    fn invalid_utf8_lines_are_ignored_without_panicking() {
        let mut decoder = SseDecoder::new();
        let events = decoder.push(b"data: \xff\xfe\n\ndata: good\n\n");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "good");
    }
}
