//! A PST message as RFC 5322 / MIME text.
//!
//! PST items are property bags, not mail files. To let the rest of the mail code (viewer, search, attachment export)
//! treat them like any other message, this writes each one as the mail file Outlook would have produced: the stored
//! transport headers when the message has them (as received), otherwise headers built from the properties; the text and
//! HTML bodies; the attachments (embedded messages as `message/rfc822`). A few `X-HFS-*` headers say where the message
//! came from in the file (folder, node, class, flags); they are ours, not part of the original.

use super::msg::{AttachData, Attachment, MessageData, Recipient};

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(data.len() * 4 / 3 + 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        s.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    s
}

fn b64_lines(data: &[u8]) -> String {
    let s = b64(data);
    let mut out = String::with_capacity(s.len() + s.len() / 76 * 2 + 2);
    for chunk in s.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push_str("\r\n");
    }
    out
}

/// An RFC 2047 encoded word for text that is not plain ASCII (otherwise the text itself).
fn word(s: &str) -> String {
    let s = s.replace(['\r', '\n'], " ");
    if s.is_ascii() && !s.contains("=?") {
        return s;
    }
    // chunks of at most 40 bytes on character boundaries
    let mut parts = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if cur.len() + c.len_utf8() > 40 {
            parts.push(std::mem::take(&mut cur));
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts.iter().map(|p| format!("=?utf-8?B?{}?=", b64(p.as_bytes()))).collect::<Vec<_>>().join(" ")
}

fn addr_display(name: &str, addr: &str) -> String {
    let name = name.trim();
    let addr = addr.trim();
    if addr.is_empty() && name.is_empty() {
        return String::new();
    }
    if addr.is_empty() {
        return format!("\"{}\"", word(name).replace('"', "'"));
    }
    if name.is_empty() || name == addr {
        // a distinguished name (Exchange) is not an address: keep it readable in angle brackets
        return format!("<{}>", addr.replace(['\r', '\n'], " "));
    }
    format!("\"{}\" <{}>", word(name).replace('"', "'"), addr.replace(['\r', '\n'], " "))
}

fn rfc2822(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    const WD: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MO: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    format!("{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000", WD[days.rem_euclid(7) as usize], d, MO[(m - 1) as usize], y, secs / 3600, secs % 3600 / 60, secs % 60)
}

fn iso(unix: i64) -> String {
    let d = rfc2822(unix);
    d
}

/// Quoted-printable text (UTF-8), CRLF line breaks.
fn qp(text: &str) -> String {
    let mut out = String::new();
    let mut line_len = 0usize;
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    for (li, line) in normalized.split('\n').enumerate() {
        if li > 0 {
            out.push_str("\r\n");
            line_len = 0;
        }
        let bytes = line.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            let last = i + 1 == bytes.len();
            let enc = if (b == b' ' || b == b'\t') && last { Some(format!("={b:02X}")) } else if b == b'=' || b > 126 || (b < 32 && b != b'\t') { Some(format!("={b:02X}")) } else { None };
            let piece = enc.unwrap_or_else(|| (b as char).to_string());
            if line_len + piece.len() > 75 {
                out.push_str("=\r\n");
                line_len = 0;
            }
            out.push_str(&piece);
            line_len += piece.len();
        }
    }
    out
}

fn kind_name(r: &Recipient) -> &'static str {
    match r.kind {
        2 => "cc",
        3 => "bcc",
        _ => "to",
    }
}

fn addr_list(m: &MessageData, kind: &str) -> String {
    let v: Vec<String> = m.recipients.iter().filter(|r| kind_name(r) == kind).map(|r| addr_display(&r.name, &r.address())).filter(|s| !s.is_empty()).collect();
    v.join(", ")
}

/// Headers of the stored transport block without the ones that describe the body (rebuilt here).
fn kept_transport_headers(h: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut skipping = false;
    for line in h.replace("\r\n", "\n").split('\n') {
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if !skipping {
                out.push(line.to_string());
            }
            continue;
        }
        let name = line.split(':').next().unwrap_or("").to_ascii_lowercase();
        skipping = matches!(name.as_str(), "content-type" | "content-transfer-encoding" | "mime-version" | "content-disposition" | "content-length" | "content-id" | "content-description") || name.starts_with("x-hfs-");
        if !skipping {
            out.push(line.to_string());
        }
    }
    out
}

fn has_header(lines: &[String], name: &str) -> bool {
    let p = format!("{}:", name.to_ascii_lowercase());
    lines.iter().any(|l| l.to_ascii_lowercase().starts_with(&p))
}

fn attachment_part(a: &Attachment, boundary_seed: usize, out: &mut Vec<u8>) {
    let name = if a.name.is_empty() { format!("attachment{}", a.nid >> 5) } else { a.name.clone() };
    let inline = !a.content_id.is_empty() && a.flags & 4 != 0 || (!a.content_id.is_empty() && a.hidden);
    let (ctype, body): (String, Vec<u8>) = match &a.data {
        AttachData::Message(inner) => ("message/rfc822".to_string(), to_eml_inner(inner, "", boundary_seed + 1)),
        AttachData::Bytes(b) => (if a.mime.is_empty() { "application/octet-stream".to_string() } else { a.mime.clone() }, b.clone()),
        AttachData::Reference(p) => ("text/plain".to_string(), format!("This attachment is a reference to a file and holds no data: {p}\r\n").into_bytes()),
        AttachData::None => ("application/octet-stream".to_string(), Vec::new()),
    };
    out.extend_from_slice(format!("Content-Type: {ctype}; name=\"{}\"\r\n", word(&name).replace('"', "'")).as_bytes());
    out.extend_from_slice(format!("Content-Disposition: {}; filename=\"{}\"\r\n", if inline { "inline" } else { "attachment" }, word(&name).replace('"', "'")).as_bytes());
    if !a.content_id.is_empty() {
        out.extend_from_slice(format!("Content-ID: <{}>\r\n", a.content_id.trim_matches(['<', '>'])).as_bytes());
    }
    if matches!(a.data, AttachData::Message(_)) {
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&body);
        out.extend_from_slice(b"\r\n");
    } else {
        out.extend_from_slice(b"Content-Transfer-Encoding: base64\r\n\r\n");
        out.extend_from_slice(b64_lines(&body).as_bytes());
    }
}

/// The message as mail-file bytes. `folder` is the folder path in the PST (put in `X-HFS-Folder`).
pub fn to_eml(m: &MessageData, folder: &str) -> Vec<u8> {
    to_eml_inner(m, folder, 0)
}

fn to_eml_inner(m: &MessageData, folder: &str, seed: usize) -> Vec<u8> {
    let mut head: Vec<String> = Vec::new();
    head.push("X-HFS-Source: Outlook PST/OST".to_string());
    if !folder.is_empty() {
        head.push(format!("X-HFS-Folder: {}", word(folder)));
    }
    if m.nid != 0 {
        head.push(format!("X-HFS-Node: {:#x}", m.nid));
    }
    if !m.class.is_empty() {
        head.push(format!("X-HFS-Class: {}", m.class));
    }
    let mut flags = Vec::new();
    flags.push(if m.is_read() { "read" } else { "unread" });
    if m.is_draft() {
        flags.push("draft");
    }
    if m.has_attachments() {
        flags.push("has-attachments");
    }
    head.push(format!("X-HFS-Flags: {}", flags.join(", ")));
    if m.recovered {
        head.push("X-HFS-Recovered: deleted from the file and found again in unused space (a leftover: parts may be missing)".to_string());
    }
    if let Some(t) = m.creation_time {
        head.push(format!("X-HFS-Created: {}", iso(t)));
    }
    if let Some(t) = m.modification_time {
        head.push(format!("X-HFS-Modified: {}", iso(t)));
    }

    let mut lines = kept_transport_headers(&m.transport_headers);
    let have_transport = !lines.is_empty();
    // sender
    let (sname, saddr) = if !m.sender_smtp.is_empty() {
        (m.sender_name.clone(), m.sender_smtp.clone())
    } else if !m.sender_addr.is_empty() {
        (m.sender_name.clone(), m.sender_addr.clone())
    } else if !m.rep_smtp.is_empty() {
        (m.rep_name.clone(), m.rep_smtp.clone())
    } else {
        (if m.rep_name.is_empty() { m.sender_name.clone() } else { m.rep_name.clone() }, m.rep_addr.clone())
    };
    if !have_transport || !has_header(&lines, "from") {
        let f = addr_display(&sname, &saddr);
        if !f.is_empty() {
            lines.push(format!("From: {f}"));
        }
    }
    for (kind, name, display) in [("to", "To", &m.display_to), ("cc", "Cc", &m.display_cc), ("bcc", "Bcc", &m.display_bcc)] {
        if have_transport && has_header(&lines, name) {
            continue;
        }
        let l = addr_list(m, kind);
        if !l.is_empty() {
            lines.push(format!("{name}: {l}"));
        } else if !display.is_empty() {
            lines.push(format!("{name}: {}", word(display)));
        }
    }
    if !have_transport || !has_header(&lines, "subject") {
        lines.push(format!("Subject: {}", word(&m.subject)));
    }
    if !has_header(&lines, "date") {
        if let Some(t) = m.submit_time.or(m.delivery_time).or(m.creation_time) {
            lines.push(format!("Date: {}", rfc2822(t)));
        }
    }
    if !has_header(&lines, "message-id") && !m.message_id.is_empty() {
        lines.push(format!("Message-ID: {}", m.message_id.replace(['\r', '\n'], " ")));
    }
    if !has_header(&lines, "in-reply-to") && !m.in_reply_to.is_empty() {
        lines.push(format!("In-Reply-To: {}", m.in_reply_to.replace(['\r', '\n'], " ")));
    }
    if !has_header(&lines, "references") && !m.references.is_empty() {
        lines.push(format!("References: {}", m.references.replace(['\r', '\n'], " ")));
    }
    if let Some(i) = m.importance {
        if !has_header(&lines, "importance") && i != 1 {
            lines.push(format!("Importance: {}", if i >= 2 { "high" } else { "low" }));
        }
    }

    let mut out: Vec<u8> = Vec::new();
    for l in head.iter().chain(lines.iter()) {
        out.extend_from_slice(l.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"MIME-Version: 1.0\r\n");

    let text = if m.text.is_empty() && m.html.is_empty() { String::new() } else { m.text.clone() };
    let has_text = !text.is_empty();
    let has_html = !m.html.is_empty();
    let has_att = !m.attachments.is_empty();
    let b_mixed = format!("----=_HFS_mixed_{seed}_{:x}", m.nid);
    let b_alt = format!("----=_HFS_alt_{seed}_{:x}", m.nid);

    let write_text = |out: &mut Vec<u8>| {
        out.extend_from_slice(b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n");
        out.extend_from_slice(qp(&text).as_bytes());
        out.extend_from_slice(b"\r\n");
    };
    let write_html = |out: &mut Vec<u8>| {
        out.extend_from_slice(b"Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n");
        out.extend_from_slice(qp(&m.html).as_bytes());
        out.extend_from_slice(b"\r\n");
    };
    let write_body = |out: &mut Vec<u8>| {
        if has_text && has_html {
            out.extend_from_slice(format!("Content-Type: multipart/alternative; boundary=\"{b_alt}\"\r\n\r\n").as_bytes());
            out.extend_from_slice(format!("--{b_alt}\r\n").as_bytes());
            write_text(out);
            out.extend_from_slice(format!("--{b_alt}\r\n").as_bytes());
            write_html(out);
            out.extend_from_slice(format!("--{b_alt}--\r\n").as_bytes());
        } else if has_html {
            write_html(out);
        } else {
            write_text(out);
        }
    };
    if has_att {
        out.extend_from_slice(format!("Content-Type: multipart/mixed; boundary=\"{b_mixed}\"\r\n\r\n").as_bytes());
        out.extend_from_slice(format!("--{b_mixed}\r\n").as_bytes());
        write_body(&mut out);
        for a in &m.attachments {
            out.extend_from_slice(format!("--{b_mixed}\r\n").as_bytes());
            attachment_part(a, seed, &mut out);
        }
        out.extend_from_slice(format!("--{b_mixed}--\r\n").as_bytes());
    } else {
        write_body(&mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::parse_message;

    #[test]
    fn dates_and_encoded_words() {
        assert_eq!(rfc2822(0), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(rfc2822(1_793_998_481), "Fri, 06 Nov 2026 20:54:41 +0000");
        assert_eq!(word("plain"), "plain");
        assert!(word("café").starts_with("=?utf-8?B?"));
    }

    #[test]
    fn a_synthesized_message_parses_back() {
        let mut m = MessageData { nid: 0x2004, subject: "Grüße / café".into(), sender_name: "Zoë".into(), sender_smtp: "zoe@example.test".into(), text: "Hello = world\nsecond line with é".into(), html: "<p>Hello</p>".into(), submit_time: Some(1_793_998_481), ..Default::default() };
        m.recipients.push(Recipient { kind: 1, name: "Ann".into(), addr_type: "SMTP".into(), email: "ann@example.test".into(), smtp: String::new() });
        m.attachments.push(Attachment { nid: 0x8025, name: "résumé.pdf".into(), mime: "application/pdf".into(), method: 1, size: Some(4), content_id: String::new(), content_location: String::new(), flags: 0, hidden: false, data: AttachData::Bytes(vec![1, 2, 3, 4]) });
        let eml = to_eml(&m, "Inbox/Sub");
        let p = parse_message(&eml);
        assert_eq!(p.subject, "Grüße / café");
        assert_eq!(p.from[0].addr, "zoe@example.test");
        assert_eq!(p.to[0].addr, "ann@example.test");
        assert_eq!(p.date, Some(1_793_998_481));
        assert!(p.text.contains("Hello = world") && p.text.contains("é"));
        assert_eq!(p.html.trim(), "<p>Hello</p>");
        assert_eq!(p.attachments.len(), 1);
        assert_eq!(p.attachments[0].name, "résumé.pdf");
        assert_eq!(p.attachments[0].data, vec![1, 2, 3, 4]);
        assert_eq!(p.header("X-HFS-Folder"), Some("Inbox/Sub"));
    }
}
