//! The description a party that holds a call sends.
//!
//! Spec: §12.8 "Hold", B§2.1, B§5.3 (2.0, spec-gap 270).
//!
//! Impl: the directions are written into the SDP the media leg made, here, so that every host and media stack holds the
//! same way and the descriptors match the sections (B§2.1). The leg keeps its own idea of what it could send; that
//! nothing is sent is the host's part ([`crate::MediaRequest::DevicesOff`]).

use serde_json::{json, Value};

/// Mark every descriptor of `described` (`{media, transports}`) and set its direction, there and in the SDP: the audio
/// `sendonly` when something is played and the direction it had admits it, everything else `inactive`.
pub(crate) fn mark(described: &mut Value, plays: bool) {
    let mut directions = vec![];
    for d in described["media"].as_array_mut().into_iter().flatten() {
        let may_send = matches!(d["direction"].as_str(), Some("sendrecv" | "sendonly"));
        let direction = if plays && may_send && d["type"] == "audio" { "sendonly" } else { "inactive" };
        d["direction"] = direction.into();
        d["hold"] = json!(true);
        directions.push(direction);
    }
    if let Some(sdp) = described.pointer("/transports/0/sdp").and_then(Value::as_str) {
        described["transports"][0]["sdp"] = redirect(sdp, &directions).into();
    }
}

/// `sdp` with the direction of its *i*-th section that is not refused (port 0) set to `directions[i]`.
fn redirect(sdp: &str, directions: &[&str]) -> String {
    let mut out = String::with_capacity(sdp.len() + 16 * directions.len());
    let mut left = directions.iter();
    let mut now: Option<&str> = None;
    for line in sdp.split_inclusive('\n') {
        let text = line.trim_end_matches(['\r', '\n']);
        if let Some(section) = text.strip_prefix("m=") {
            let refused = section.split(' ').nth(1).is_some_and(|port| port == "0");
            end_section(&mut out, now.take());
            now = if refused { None } else { left.next().copied() };
        } else if now.is_some() && matches!(text, "a=sendrecv" | "a=sendonly" | "a=recvonly" | "a=inactive") {
            continue;
        }
        out.push_str(line);
    }
    end_section(&mut out, now);
    out
}

fn end_section(out: &mut String, direction: Option<&str>) {
    let Some(direction) = direction else { return };
    if !out.ends_with('\n') {
        out.push_str("\r\n");
    }
    out.push_str("a=");
    out.push_str(direction);
    out.push_str("\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    const SDP: &str = "v=0\r\na=sendrecv\r\nm=audio 9 X 111\r\na=sendrecv\r\na=mid:0\r\nm=video 0 X 96\r\na=inactive\r\nm=video 9 X 96\r\na=mid:2";

    #[test]
    fn the_sections_say_what_the_descriptors_say() {
        let mut d = json!({"media": [{"type": "audio", "direction": "sendrecv"}, {"type": "video", "direction": "sendrecv"}],
                           "transports": [{"id": "transport:webrtc", "sdp": SDP}]});
        mark(&mut d, true);
        assert_eq!(d["media"], json!([{"type": "audio", "direction": "sendonly", "hold": true}, {"type": "video", "direction": "inactive", "hold": true}]));
        assert_eq!(d["transports"][0]["sdp"], "v=0\r\na=sendrecv\r\nm=audio 9 X 111\r\na=mid:0\r\na=sendonly\r\n\
                                               m=video 0 X 96\r\na=inactive\r\nm=video 9 X 96\r\na=mid:2\r\na=inactive\r\n");
    }

    #[test]
    fn nothing_is_played_where_the_direction_does_not_admit_it() {
        for direction in ["recvonly", "inactive"] {
            let mut d = json!({"media": [{"type": "audio", "direction": direction}], "transports": [{"id": "transport:webrtc"}]});
            mark(&mut d, true);
            assert_eq!(d["media"][0]["direction"], "inactive");
        }
    }
}
