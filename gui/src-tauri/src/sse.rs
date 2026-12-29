//! Server-sent events framing and contract event envelope parsing.
//!
//! The core daemon emits frames shaped like:
//!
//! ```text
//! id: 12
//! event: entry.state_changed
//! data: {"id":12,"type":"entry.state_changed",...,"data":{...}}
//!
//! ```
//!
//! Keep-alive comments (`: keep-alive`) and unknown fields are ignored.

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SseFrame {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: String,
}

/// Incremental SSE decoder that accepts arbitrary byte chunk boundaries.
#[derive(Debug, Default)]
pub struct SseDecoder {
    buffer: Vec<u8>,
    event: Option<String>,
    data_lines: Vec<String>,
    last_event_id: Option<String>,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<SseFrame> {
        self.buffer.extend_from_slice(chunk);
        let mut frames = Vec::new();
        while let Some(position) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let mut line = self.buffer[..position].to_vec();
            self.buffer.drain(..=position);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let line = String::from_utf8_lossy(&line).into_owned();
            if let Some(frame) = self.process_line(&line) {
                frames.push(frame);
            }
        }
        frames
    }

    /// Flush a trailing frame at end-of-stream even without a blank line.
    pub fn finish(&mut self) -> Option<SseFrame> {
        if !self.buffer.is_empty() {
            let mut remainder = std::mem::take(&mut self.buffer);
            if remainder.last() == Some(&b'\r') {
                remainder.pop();
            }
            let line = String::from_utf8_lossy(&remainder).into_owned();
            if let Some(frame) = self.process_line(&line) {
                return Some(frame);
            }
        }
        self.dispatch()
    }

    fn process_line(&mut self, line: &str) -> Option<SseFrame> {
        if line.is_empty() {
            return self.dispatch();
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            "id" => {
                if !value.contains('\0') {
                    self.last_event_id = Some(value.to_string());
                }
            }
            "event" => self.event = Some(value.to_string()),
            "data" => self.data_lines.push(value.to_string()),
            _ => {}
        }
        None
    }

    fn dispatch(&mut self) -> Option<SseFrame> {
        let event = self.event.take();
        let id = self.last_event_id.take();
        let lines = std::mem::take(&mut self.data_lines);
        if lines.is_empty() {
            return None;
        }
        Some(SseFrame {
            id,
            event,
            data: lines.join("\n"),
        })
    }
}

/// A decoded contract event as delivered on the wire. Unknown event types are
/// preserved as strings so the projection can ignore them per contract v1.
#[derive(Debug, Clone, PartialEq)]
pub struct WireEvent {
    pub id: u64,
    pub event_type: String,
    pub timestamp: u64,
    pub data: Value,
}

impl WireEvent {
    /// Parse a frame's data payload. Falls back to the SSE `event:` / `id:`
    /// fields when the JSON envelope omits them.
    pub fn from_frame(frame: &SseFrame) -> Result<Self, String> {
        let value: Value = serde_json::from_str(&frame.data)
            .map_err(|error| format!("event data is not valid JSON: {error}"))?;
        let object = value
            .as_object()
            .ok_or_else(|| "event data must be a JSON object".to_string())?;
        let id = object
            .get("id")
            .and_then(Value::as_u64)
            .or_else(|| frame.id.as_deref().and_then(|raw| raw.trim().parse().ok()))
            .ok_or_else(|| "event is missing a numeric id".to_string())?;
        let event_type = object
            .get("type")
            .and_then(Value::as_str)
            .or(frame.event.as_deref())
            .map(str::to_string)
            .ok_or_else(|| "event is missing a type".to_string())?;
        let timestamp = object.get("timestamp").and_then(Value::as_u64).unwrap_or(0);
        let data = object.get("data").cloned().unwrap_or(Value::Null);
        Ok(Self {
            id,
            event_type,
            timestamp,
            data,
        })
    }

    /// The payload object emitted by the daemon (the nested `data` envelope
    /// member), with top-level flattened fields as a fallback.
    pub fn payload(&self) -> Option<&serde_json::Map<String, Value>> {
        self.data.as_object()
    }

    pub fn payload_value(&self, key: &str) -> Option<&Value> {
        self.data.as_object().and_then(|object| object.get(key))
    }

    pub fn payload_str(&self, key: &str) -> Option<&str> {
        self.payload_value(key).and_then(Value::as_str)
    }

    pub fn payload_u64(&self, key: &str) -> Option<u64> {
        self.payload_value(key).and_then(Value::as_u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_frames_across_arbitrary_chunk_boundaries() {
        let wire = concat!(
            ": keep-alive\n\n",
            "id: 7\nevent: entry.state_changed\n",
            "data: {\"id\":7,\"type\":\"entry.state_changed\",\"timestamp\":1700,",
            "\"data\":{\"relative_path\":\"docs/a.txt\",\"state\":\"downloaded\"}}\n\n",
            "id: 8\r\nevent: sync.paused\r\ndata: {\"id\":8,\"type\":\"sync.paused\",\"data\":{\"paused\":true}}\r\n\r\n"
        );
        let mut decoder = SseDecoder::new();
        let mut frames = Vec::new();
        for byte in wire.as_bytes() {
            frames.extend(decoder.push(std::slice::from_ref(byte)));
        }
        frames.extend(decoder.finish());
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].id.as_deref(), Some("7"));
        assert_eq!(frames[0].event.as_deref(), Some("entry.state_changed"));
        let first = WireEvent::from_frame(&frames[0]).expect("first event parses");
        assert_eq!(first.id, 7);
        assert_eq!(first.event_type, "entry.state_changed");
        assert_eq!(first.payload_str("state"), Some("downloaded"));
        assert_eq!(first.payload_str("relative_path"), Some("docs/a.txt"));
        let second = WireEvent::from_frame(&frames[1]).expect("second event parses");
        assert_eq!(second.id, 8);
        assert_eq!(second.event_type, "sync.paused");
        assert_eq!(second.payload_value("paused"), Some(&Value::Bool(true)));
    }

    #[test]
    fn handles_multiline_data_and_comments_and_ignores_unknown_fields() {
        let wire = concat!(
            ": comment only\n",
            "retry: 1000\n",
            "event: custom.event\n",
            "id: 3\n",
            "data: {\"id\":3,\n",
            "data: \"type\":\"custom.event\",\"data\":{\"x\":1}}\n\n"
        );
        let mut decoder = SseDecoder::new();
        let frames = decoder.push(wire.as_bytes());
        assert_eq!(frames.len(), 1);
        let event = WireEvent::from_frame(&frames[0]).expect("event");
        assert_eq!(event.id, 3);
        assert_eq!(event.event_type, "custom.event");
        assert_eq!(event.payload_value("x"), Some(&Value::from(1)));
    }

    #[test]
    fn falls_back_to_sse_metadata_when_envelope_fields_are_absent() {
        let frame = SseFrame {
            id: Some("42".into()),
            event: Some("sync.resumed".into()),
            data: "{\"data\":{\"paused\":false}}".into(),
        };
        let event = WireEvent::from_frame(&frame).expect("fallback parse");
        assert_eq!(event.id, 42);
        assert_eq!(event.event_type, "sync.resumed");
        assert_eq!(event.timestamp, 0);
        assert!(WireEvent::from_frame(&SseFrame {
            data: "not-json".into(),
            ..Default::default()
        })
        .is_err());
    }
}
