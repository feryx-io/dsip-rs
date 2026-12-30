//! What a message's media descriptors say of its sender.
//!
//! Spec: §12.8 "Hold" (2.0, spec-gap 270).

use serde_json::Value;

/// Whether the media descriptors of `payload` (an `update`, or the `answer` to one) say that its sender holds the call:
/// there is one, and every one has `hold: true`. A mark on some only says nothing.
///
/// Spec: §12.8 "Hold".
pub fn holds(payload: &Value) -> bool {
    let media = payload.get("media").and_then(Value::as_array);
    media.is_some_and(|m| !m.is_empty() && m.iter().all(|d| d.get("hold") == Some(&Value::Bool(true))))
}
