//! The user's Gmail Takeout mbox, recovered from the deleted file on the laptop image (`_work/mail_corpus/laptop`; the
//! test is skipped when it is absent). The numbers were checked against Python's `mailbox` and `email` modules: all 118
//! messages agree on subject, From/To/Cc, date, Message-ID, labels and Received count; the text bodies agree once
//! mbox `>From ` quoting is removed; and every attachment agrees in name, type, size and SHA-256 except one whose
//! base64 holds other files' clusters (the deleted mbox was partly overwritten).

use hfs_analyze::mail::{parse_message, split_mbox, unescape_from};

#[test]
fn takeout_mbox_reads_like_pythons_email_module() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../_work/mail_corpus/laptop/All mail Including Spam and Trash.mbox");
    let Ok(data) = std::fs::read(path) else { return };
    let entries = split_mbox(&data);
    assert_eq!(entries.len(), 118);
    let msgs: Vec<_> = entries.iter().map(|e| parse_message(&unescape_from(&data[e.start..e.end]))).collect();
    assert_eq!(msgs[0].subject, "Chicago is breathing a sigh of relief today");
    assert_eq!(msgs[0].date, Some(1_572_609_365));
    assert_eq!(msgs[0].labels, vec!["Inbox", "Category Updates", "Unread"]);
    assert_eq!(msgs[0].received.len(), 3);
    assert_eq!(msgs[0].received[1].ips, vec!["198.2.131.231"]);
    assert_eq!(entries[0].envelope_time, Some(1_572_611_185));
    assert_eq!(msgs.iter().map(|m| m.attachments.len()).sum::<usize>(), 14);
    let rn = msgs.iter().flat_map(|m| &m.attachments).find(|a| a.name == "RN.jpg").expect("RN.jpg");
    assert_eq!((rn.size, rn.sha256.as_str()), (120_992, "7ca7646a0a725aec8140db5bbce606d773fd5d7939db9140708aafd59e18b54b"));
    assert!(msgs.iter().all(|m| m.date.is_some() || m.subject.is_empty()), "only the damaged message has no date");
}
