//! PST / OST: the messaging layer ([MS-PST] section 2.4): folders, messages, recipients and attachments.
//!
//! Folders are the nodes of type "normal folder" (and search folder); a message belongs to the folder named in its node's
//! parent field. Messages whose folder cannot be found are still listed, under `(orphaned)`.

use std::collections::{HashMap, HashSet};
use std::io;

use super::ltp::{self, NodeRef, Pc, Tc, Value};
use super::ndb::{Info, Nbt, Ndb, Source, Variant};
use super::rtf;

pub const NID_ROOT_FOLDER: u32 = 0x122;
pub const NID_MESSAGE_STORE: u32 = 0x21;
const TYPE_NORMAL_FOLDER: u32 = 0x02;
const TYPE_SEARCH_FOLDER: u32 = 0x03;
const TYPE_NORMAL_MESSAGE: u32 = 0x04;
const TYPE_ASSOC_MESSAGE: u32 = 0x08;
const TYPE_ATTACHMENT: u32 = 0x05;
const TYPE_HIERARCHY_TABLE: u32 = 0x0D;
const TYPE_CONTENTS_TABLE: u32 = 0x0E;
const TYPE_ASSOC_CONTENTS_TABLE: u32 = 0x0F;
const TYPE_ATTACHMENT_TABLE: u32 = 0x11;
const TYPE_RECIPIENT_TABLE: u32 = 0x12;

fn nid_type(nid: u32) -> u32 {
    nid & 0x1F
}

// property ids
const P_SUBJECT: u16 = 0x0037;
const P_CLASS: u16 = 0x001A;
const P_BODY: u16 = 0x1000;
const P_HTML: u16 = 0x1013;
const P_RTF: u16 = 0x1009;
const P_HEADERS: u16 = 0x007D;
const P_MESSAGE_ID: u16 = 0x1035;
const P_IN_REPLY_TO: u16 = 0x1042;
const P_REFERENCES: u16 = 0x1039;
const P_FLAGS: u16 = 0x0E07;
const P_IMPORTANCE: u16 = 0x0017;
const P_SENSITIVITY: u16 = 0x0036;
const P_SENDER_NAME: u16 = 0x0C1A;
const P_SENDER_ADDR: u16 = 0x0C1F;
const P_SENDER_TYPE: u16 = 0x0C1E;
const P_SENDER_SMTP: u16 = 0x5D01;
const P_REP_NAME: u16 = 0x0042;
const P_REP_ADDR: u16 = 0x0065;
const P_REP_TYPE: u16 = 0x0064;
const P_REP_SMTP: u16 = 0x5D02;
const P_DISPLAY_TO: u16 = 0x0E04;
const P_DISPLAY_CC: u16 = 0x0E03;
const P_DISPLAY_BCC: u16 = 0x0E02;
const P_SUBMIT_TIME: u16 = 0x0039;
const P_DELIVERY_TIME: u16 = 0x0E06;
const P_CREATION_TIME: u16 = 0x3007;
const P_MODIFICATION_TIME: u16 = 0x3008;
const P_SIZE: u16 = 0x0E08;
const P_CODEPAGE_INTERNET: u16 = 0x3FDE;
const P_NAME: u16 = 0x3001;
const P_CONTENT_COUNT: u16 = 0x3602;
const P_UNREAD_COUNT: u16 = 0x3603;
const P_CONTAINER_CLASS: u16 = 0x3613;
// recipient table
const P_RECIP_TYPE: u16 = 0x0C15;
const P_ADDR_TYPE: u16 = 0x3002;
const P_EMAIL: u16 = 0x3003;
const P_SMTP: u16 = 0x39FE;
// attachments
const P_ATT_DATA: u16 = 0x3701;
const P_ATT_FILENAME: u16 = 0x3704;
const P_ATT_METHOD: u16 = 0x3705;
const P_ATT_LONG_FILENAME: u16 = 0x3707;
const P_ATT_MIME: u16 = 0x370E;
const P_ATT_CONTENT_ID: u16 = 0x3712;
const P_ATT_FLAGS: u16 = 0x3714;
const P_ATT_HIDDEN: u16 = 0x7FFE;
const P_ATT_CONTENT_LOCATION: u16 = 0x3713;

#[derive(Debug, Clone)]
pub struct FolderInfo {
    pub nid: u32,
    pub parent: u32,
    pub name: String,
    /// Names from the top, joined by `/`.
    pub path: String,
    pub search_folder: bool,
    /// "IPF.Note", "IPF.Contact", ... (the folder's container class).
    pub class: String,
    pub content_count: Option<i64>,
    pub unread_count: Option<i64>,
    /// Messages found in the file for this folder (normal messages; FAI messages are not counted).
    pub messages: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Recipient {
    /// 1 = To, 2 = Cc, 3 = Bcc, 0 = unknown
    pub kind: u8,
    pub name: String,
    pub addr_type: String,
    /// The address as stored: SMTP, or an Exchange distinguished name when `addr_type` is "EX".
    pub email: String,
    pub smtp: String,
}

impl Recipient {
    /// The best mail address: the SMTP address when known.
    pub fn address(&self) -> String {
        if !self.smtp.is_empty() {
            self.smtp.clone()
        } else if self.addr_type.eq_ignore_ascii_case("SMTP") || self.email.contains('@') {
            self.email.clone()
        } else {
            self.email.clone()
        }
    }
}

#[derive(Debug, Clone)]
pub enum AttachData {
    Bytes(Vec<u8>),
    Message(Box<MessageData>),
    /// The attachment is a reference to a file (by-reference attachments store no data).
    Reference(String),
    None,
}

#[derive(Debug, Clone)]
pub struct Attachment {
    pub nid: u32,
    pub name: String,
    pub mime: String,
    pub method: i64,
    pub size: Option<i64>,
    pub content_id: String,
    pub content_location: String,
    pub flags: i64,
    pub hidden: bool,
    pub data: AttachData,
}

#[derive(Debug, Clone, Default)]
pub struct MessageData {
    pub nid: u32,
    pub class: String,
    pub subject: String,
    pub sender_name: String,
    pub sender_addr: String,
    pub sender_addr_type: String,
    pub sender_smtp: String,
    pub rep_name: String,
    pub rep_addr: String,
    pub rep_addr_type: String,
    pub rep_smtp: String,
    pub display_to: String,
    pub display_cc: String,
    pub display_bcc: String,
    pub submit_time: Option<i64>,
    pub delivery_time: Option<i64>,
    pub creation_time: Option<i64>,
    pub modification_time: Option<i64>,
    pub flags: i64,
    pub importance: Option<i64>,
    pub sensitivity: Option<i64>,
    pub size: Option<i64>,
    pub message_id: String,
    pub in_reply_to: String,
    pub references: String,
    pub transport_headers: String,
    pub text: String,
    pub html: String,
    /// The RTF body when the message has one, decompressed.
    pub rtf: String,
    pub recipients: Vec<Recipient>,
    pub attachments: Vec<Attachment>,
    pub notes: Vec<String>,
    /// The message was deleted and found again in unused space of the file.
    pub recovered: bool,
}

impl MessageData {
    pub fn is_read(&self) -> bool {
        self.flags & 1 != 0
    }
    pub fn is_draft(&self) -> bool {
        self.flags & 8 != 0
    }
    pub fn has_attachments(&self) -> bool {
        self.flags & 0x10 != 0 || !self.attachments.is_empty()
    }
    /// The best time for "when": delivery, else submission, else creation.
    pub fn when(&self) -> Option<i64> {
        self.delivery_time.or(self.submit_time).or(self.creation_time)
    }
}

/// Facts about the store as a whole.
#[derive(Debug, Clone, Default)]
pub struct StoreInfo {
    pub display_name: String,
    /// `PidTagPstPassword` is set: the password is only a 32-bit check value; the data is not encrypted by it.
    pub password_set: bool,
}

pub struct Pst {
    pub ndb: Ndb,
    /// Deleted messages found in unused space of the file: node id -> the node entry that still reads back correctly.
    recovered: HashMap<u32, Nbt>,
}

fn strip_subject_prefix(s: &str) -> String {
    // Outlook stores "\u{1}" + a count character in front of the subject when it has a prefix such as "RE: "
    let mut c = s.chars();
    if c.next() == Some('\u{1}') {
        c.next();
        return c.as_str().to_string();
    }
    s.to_string()
}

impl Pst {
    pub fn open(src: Box<dyn Source>) -> io::Result<Self> {
        Ok(Self { ndb: Ndb::open(src)?, recovered: HashMap::new() })
    }

    pub fn info(&self) -> &Info {
        &self.ndb.info
    }

    fn node(&self, nid: u32) -> Option<NodeRef> {
        self.ndb.nbt.get(&nid).or_else(|| self.recovered.get(&nid)).map(|n| NodeRef { data: n.data, sub: n.sub })
    }

    pub fn store_info(&mut self) -> StoreInfo {
        let mut s = StoreInfo::default();
        if let Some(n) = self.node(NID_MESSAGE_STORE) {
            if let Ok(pc) = Pc::load(&mut self.ndb, n) {
                s.display_name = pc.str(&mut self.ndb, P_NAME).unwrap_or_default();
                // all ones is what Exchange-cached files store; zero is "no password"
                s.password_set = pc.int(&mut self.ndb, 0x67FF).is_some_and(|v| v != 0 && v as i32 != -1);
            }
        }
        s
    }

    /// The row ids of a folder's table (hierarchy 0x0D, contents 0x0E, FAI contents 0x0F): node ids of its items.
    fn table_ids(&mut self, folder: u32, table_type: u32) -> Vec<u32> {
        let tn = (folder & !0x1F) | table_type;
        match self.node(tn) {
            Some(n) => ltp::row_ids(&mut self.ndb, n).unwrap_or_default(),
            None => Vec::new(),
        }
    }

    /// Every folder, with its path, sorted by path. The tree follows each folder's hierarchy table (as Outlook does); a folder
    /// no table leads to is listed under `(unlinked)`. Message counts come from the contents tables and the node tree.
    pub fn folders(&mut self) -> Vec<FolderInfo> {
        let all: Vec<(u32, bool)> = {
            let mut v: Vec<(u32, bool)> = self.ndb.nbt.values().filter(|n| matches!(nid_type(n.nid), TYPE_NORMAL_FOLDER | TYPE_SEARCH_FOLDER)).map(|n| (n.nid, nid_type(n.nid) == TYPE_SEARCH_FOLDER)).collect();
            v.sort();
            v
        };
        let known: HashSet<u32> = all.iter().map(|f| f.0).collect();
        // parent of each folder from the hierarchy tables, falling back to the node's own parent field
        let mut parent_of: HashMap<u32, u32> = HashMap::new();
        for (nid, _) in &all {
            for child in self.table_ids(*nid, TYPE_HIERARCHY_TABLE) {
                if known.contains(&child) && child != *nid {
                    parent_of.entry(child).or_insert(*nid);
                }
            }
        }
        for (nid, _) in &all {
            if !parent_of.contains_key(nid) && *nid != NID_ROOT_FOLDER {
                if let Some(n) = self.ndb.nbt.get(nid) {
                    if n.parent != *nid && known.contains(&n.parent) {
                        parent_of.insert(*nid, n.parent);
                    }
                }
            }
        }
        let mut by_parent_msgs: HashMap<u32, usize> = HashMap::new();
        for n in self.ndb.nbt.values().filter(|n| nid_type(n.nid) == TYPE_NORMAL_MESSAGE) {
            *by_parent_msgs.entry(n.parent).or_default() += 1;
        }
        let mut infos: HashMap<u32, FolderInfo> = HashMap::new();
        for (nid, search) in &all {
            let mut f = FolderInfo { nid: *nid, parent: parent_of.get(nid).copied().unwrap_or(0), name: String::new(), path: String::new(), search_folder: *search, class: String::new(), content_count: None, unread_count: None, messages: 0 };
            if let Some(node) = self.node(*nid) {
                if let Ok(pc) = Pc::load(&mut self.ndb, node) {
                    f.name = pc.str(&mut self.ndb, P_NAME).unwrap_or_default();
                    f.class = pc.str(&mut self.ndb, P_CONTAINER_CLASS).unwrap_or_default();
                    f.content_count = pc.int(&mut self.ndb, P_CONTENT_COUNT);
                    f.unread_count = pc.int(&mut self.ndb, P_UNREAD_COUNT);
                }
            }
            f.messages = if *search { *by_parent_msgs.get(nid).unwrap_or(&0) } else { self.message_nids(*nid, false).len() };
            infos.insert(*nid, f);
        }
        let names: HashMap<u32, (u32, String)> = infos.iter().map(|(k, f)| (*k, (f.parent, f.name.clone()))).collect();
        let mut out: Vec<FolderInfo> = infos
            .into_values()
            .map(|mut f| {
                let mut parts = Vec::new();
                let mut cur = f.nid;
                let mut seen = HashSet::new();
                let mut reached_root = cur == NID_ROOT_FOLDER;
                while let Some((p, n)) = names.get(&cur) {
                    if !seen.insert(cur) {
                        break;
                    }
                    if !n.is_empty() {
                        parts.push(n.clone());
                    }
                    if *p == 0 || *p == cur {
                        break;
                    }
                    cur = *p;
                    if cur == NID_ROOT_FOLDER {
                        reached_root = true;
                    }
                }
                if !reached_root && f.nid != NID_ROOT_FOLDER {
                    parts.push("(unlinked)".to_string());
                }
                parts.reverse();
                f.path = parts.join("/");
                f
            })
            .collect();
        out.sort_by(|a, b| a.path.to_lowercase().cmp(&b.path.to_lowercase()).then(a.nid.cmp(&b.nid)));
        out
    }

    /// The nodes of the messages in `folder`: its contents table plus the messages whose node says this folder is their parent.
    /// With `with_assoc`, the folder-associated (hidden) messages as well.
    pub fn message_nids(&mut self, folder: u32, with_assoc: bool) -> Vec<u32> {
        let listed = self.table_ids(folder, TYPE_CONTENTS_TABLE);
        let mut v: Vec<u32> = listed.into_iter().filter(|n| nid_type(*n) == TYPE_NORMAL_MESSAGE && self.ndb.nbt.contains_key(n)).collect();
        if with_assoc {
            let assoc = self.table_ids(folder, TYPE_ASSOC_CONTENTS_TABLE);
            v.extend(assoc.into_iter().filter(|n| nid_type(*n) == TYPE_ASSOC_MESSAGE && self.ndb.nbt.contains_key(n)));
        }
        let have: HashSet<u32> = v.iter().copied().collect();
        let mut extra: Vec<u32> = self
            .ndb
            .nbt
            .values()
            .filter(|n| n.parent == folder && !have.contains(&n.nid) && (nid_type(n.nid) == TYPE_NORMAL_MESSAGE || (with_assoc && nid_type(n.nid) == TYPE_ASSOC_MESSAGE)))
            .map(|n| n.nid)
            .collect();
        extra.sort();
        v.sort();
        v.extend(extra);
        v
    }

    /// Normal messages that no folder lists and whose parent is not a folder of the file.
    pub fn orphan_message_nids(&mut self, folders: &[FolderInfo]) -> Vec<u32> {
        let mut listed: HashSet<u32> = HashSet::new();
        for f in folders.iter().filter(|f| !f.search_folder) {
            listed.extend(self.message_nids(f.nid, false));
        }
        let mut v: Vec<u32> = self.ndb.nbt.values().filter(|n| nid_type(n.nid) == TYPE_NORMAL_MESSAGE && !listed.contains(&n.nid)).map(|n| n.nid).collect();
        v.sort();
        v
    }

    /// Read one message (with its recipients and attachments) by node id.
    pub fn read_message(&mut self, nid: u32) -> io::Result<MessageData> {
        let node = self.node(nid).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("node {nid:#x} is not in the file")))?;
        let mut m = self.read_message_ref(node, 0)?;
        m.nid = nid;
        m.recovered = self.recovered.contains_key(&nid);
        Ok(m)
    }

    fn read_message_ref(&mut self, node: NodeRef, depth: usize) -> io::Result<MessageData> {
        let ndb = &mut self.ndb;
        let pc = Pc::load(ndb, node)?;
        let mut m = MessageData::default();
        let s = |ndb: &mut Ndb, id| pc.str(ndb, id).unwrap_or_default();
        m.class = s(ndb, P_CLASS);
        m.subject = strip_subject_prefix(&s(ndb, P_SUBJECT));
        m.sender_name = s(ndb, P_SENDER_NAME);
        m.sender_addr = s(ndb, P_SENDER_ADDR);
        m.sender_addr_type = s(ndb, P_SENDER_TYPE);
        m.sender_smtp = s(ndb, P_SENDER_SMTP);
        m.rep_name = s(ndb, P_REP_NAME);
        m.rep_addr = s(ndb, P_REP_ADDR);
        m.rep_addr_type = s(ndb, P_REP_TYPE);
        m.rep_smtp = s(ndb, P_REP_SMTP);
        m.display_to = s(ndb, P_DISPLAY_TO);
        m.display_cc = s(ndb, P_DISPLAY_CC);
        m.display_bcc = s(ndb, P_DISPLAY_BCC);
        m.submit_time = pc.time(ndb, P_SUBMIT_TIME);
        m.delivery_time = pc.time(ndb, P_DELIVERY_TIME);
        m.creation_time = pc.time(ndb, P_CREATION_TIME);
        m.modification_time = pc.time(ndb, P_MODIFICATION_TIME);
        m.flags = pc.int(ndb, P_FLAGS).unwrap_or(0);
        m.importance = pc.int(ndb, P_IMPORTANCE);
        m.sensitivity = pc.int(ndb, P_SENSITIVITY);
        m.size = pc.int(ndb, P_SIZE);
        m.message_id = s(ndb, P_MESSAGE_ID);
        m.in_reply_to = s(ndb, P_IN_REPLY_TO);
        m.references = s(ndb, P_REFERENCES);
        m.transport_headers = s(ndb, P_HEADERS);
        m.text = s(ndb, P_BODY);
        // HTML body: binary in the Internet code page, or a string
        match pc.get(ndb, P_HTML) {
            Some(Value::Str(h)) => m.html = h,
            Some(Value::Bin(b)) => {
                let cp = pc.int(ndb, P_CODEPAGE_INTERNET).unwrap_or(0) as u32;
                m.html = if cp == 65001 || cp == 0 { String::from_utf8(b.clone()).unwrap_or_else(|_| ltp::decode_ansi(&b, 1252)) } else { ltp::decode_ansi(&b, cp) };
            }
            _ => {}
        }
        if let Some(c) = pc.bin(ndb, P_RTF) {
            match rtf::decompress(&c) {
                // RTF is bytes; keep them as Latin-1 text so every byte survives
                Some(r) => m.rtf = r.iter().map(|&b| b as char).collect(),
                None => m.notes.push("the compressed RTF body could not be decompressed".into()),
            }
        }
        if m.text.is_empty() && m.html.is_empty() && !m.rtf.is_empty() {
            match rtf::read(m.rtf.chars().map(|c| c as u32 as u8).collect::<Vec<u8>>().as_slice()) {
                rtf::Rtf::Html(h) => m.html = h,
                rtf::Rtf::Text(t) => m.text = t,
            }
        }

        // recipients and attachments live in the message's subnodes
        let subs = pc.subnodes().clone();
        if let Some((_, n)) = subs.iter().filter(|(k, _)| nid_type(**k) == TYPE_RECIPIENT_TABLE).min_by_key(|(k, _)| **k) {
            match Tc::load(ndb, *n) {
                Ok(tc) => {
                    for row in tc.rows {
                        let get = |id: u16| row.cells.get(&id).and_then(|v| v.as_str()).unwrap_or("").to_string();
                        m.recipients.push(Recipient {
                            kind: row.cells.get(&P_RECIP_TYPE).and_then(Value::as_int).unwrap_or(0) as u8,
                            name: get(P_NAME),
                            addr_type: get(P_ADDR_TYPE),
                            email: get(P_EMAIL),
                            smtp: get(P_SMTP),
                        });
                    }
                }
                Err(e) => m.notes.push(format!("the recipient table could not be read: {e}")),
            }
        }
        let mut att_nids: Vec<u32> = subs.keys().copied().filter(|k| nid_type(*k) == TYPE_ATTACHMENT).collect();
        att_nids.sort();
        let _ = TYPE_ATTACHMENT_TABLE;
        for an in att_nids {
            let node = subs[&an];
            match self.read_attachment(an, node, depth) {
                Ok(a) => m.attachments.push(a),
                Err(e) => m.notes.push(format!("attachment {an:#x} could not be read: {e}")),
            }
        }
        Ok(m)
    }

    fn read_attachment(&mut self, nid: u32, node: NodeRef, depth: usize) -> io::Result<Attachment> {
        let pc = Pc::load(&mut self.ndb, node)?;
        let ndb = &mut self.ndb;
        let name = [P_ATT_LONG_FILENAME, P_ATT_FILENAME, P_NAME].iter().find_map(|&id| pc.str(ndb, id).filter(|s| !s.is_empty())).unwrap_or_default();
        let method = pc.int(ndb, P_ATT_METHOD).unwrap_or(1);
        let mut a = Attachment {
            nid,
            name,
            mime: pc.str(ndb, P_ATT_MIME).unwrap_or_default(),
            method,
            size: pc.int(ndb, 0x0E20),
            content_id: pc.str(ndb, P_ATT_CONTENT_ID).unwrap_or_default(),
            content_location: pc.str(ndb, P_ATT_CONTENT_LOCATION).unwrap_or_default(),
            flags: pc.int(ndb, P_ATT_FLAGS).unwrap_or(0),
            hidden: pc.int(ndb, P_ATT_HIDDEN).is_some_and(|v| v != 0),
            data: AttachData::None,
        };
        match pc.type_of(P_ATT_DATA) {
            Some(ltp::PT_OBJECT) => {
                if let Some(Value::Object(sub_nid, _)) = pc.get(ndb, P_ATT_DATA) {
                    if let Some(n) = pc.subnode(sub_nid) {
                        if method == 5 && depth < 8 {
                            let inner = self.read_message_ref(n, depth + 1)?;
                            a.data = AttachData::Message(Box::new(inner));
                        } else {
                            // an OLE object or other embedded object: its bytes
                            a.data = AttachData::Bytes(self.ndb.data_bytes(n.data)?);
                        }
                    }
                }
            }
            Some(_) => {
                if let Some(b) = pc.bin(ndb, P_ATT_DATA) {
                    a.data = AttachData::Bytes(b);
                }
            }
            None => {
                if method >= 2 && method <= 4 {
                    a.data = AttachData::Reference(pc.str(ndb, 0x3708).or_else(|| pc.str(ndb, 0x3701)).unwrap_or_default());
                }
            }
        }
        Ok(a)
    }

    /// Find messages that were deleted from the file but can still be read: older versions of the node and block trees (the
    /// format never overwrites a page, it writes a new one and frees the old) still list them, and their data blocks stay in
    /// free space until something else is written there. A message is only recovered when its blocks still read back with
    /// matching checksums. Returns `(node id, folder it was in)` for each; read them with [`Pst::read_message`].
    pub fn recover_deleted(&mut self, progress: &mut dyn FnMut(u64, u64) -> bool) -> io::Result<Vec<(u32, u32)>> {
        let orphans = self.ndb.scan_orphan_pages(progress)?;
        // blocks only the old block-tree pages know about
        for b in orphans.bbt {
            if !self.ndb.bbt.contains_key(&b.bid) {
                self.ndb.strict.insert(b.bid);
                self.ndb.bbt.insert(b.bid, b);
            }
        }
        // candidate nodes: messages no live node has the id of; newest version (highest data block id) first
        let mut by_nid: HashMap<u32, Vec<Nbt>> = HashMap::new();
        for n in orphans.nbt {
            if nid_type(n.nid) == TYPE_NORMAL_MESSAGE && !self.ndb.nbt.contains_key(&n.nid) {
                by_nid.entry(n.nid).or_default().push(n);
            }
        }
        let mut out = Vec::new();
        let mut nids: Vec<u32> = by_nid.keys().copied().collect();
        nids.sort();
        for nid in nids {
            let mut versions = by_nid.remove(&nid).unwrap_or_default();
            versions.sort_by_key(|n| std::cmp::Reverse(n.data));
            versions.dedup_by_key(|n| (n.data, n.sub));
            for v in versions {
                if self.ndb.data_blocks(v.data).is_err() {
                    continue; // overwritten or never complete
                }
                if v.sub != 0 && self.ndb.subnodes(v.sub).is_err() {
                    continue;
                }
                self.recovered.insert(nid, v);
                // it must really be a message: its property context has to read
                if self.read_message(nid).is_ok() {
                    out.push((nid, v.parent));
                    break;
                }
                self.recovered.remove(&nid);
            }
        }
        Ok(out)
    }

    /// Is this node one found by [`Pst::recover_deleted`] (not part of the live file)?
    pub fn is_recovered(&self, nid: u32) -> bool {
        self.recovered.contains_key(&nid)
    }
    /// Every property of a node that is a property context: (id, type, value as text). For inspection.
    pub fn node_properties(&mut self, nid: u32) -> io::Result<Vec<(u16, u16, String)>> {
        let node = self.node(nid).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("node {nid:#x} is not in the file")))?;
        let pc = Pc::load(&mut self.ndb, node)?;
        let ids = pc.ids().to_vec();
        let mut out = Vec::new();
        for id in ids {
            let ty = pc.type_of(id).unwrap_or(0);
            let text = match pc.get(&mut self.ndb, id) {
                Some(Value::Str(s)) => format!("{:?}", s.chars().take(120).collect::<String>()),
                Some(Value::Bin(b)) => format!("{} bytes {}", b.len(), b.iter().take(24).map(|x| format!("{x:02x}")).collect::<String>()),
                Some(v) => format!("{v:?}"),
                None => "(unreadable)".to_string(),
            };
            out.push((id, ty, text));
        }
        Ok(out)
    }

    /// Is this the 4096-byte-page layout, the ANSI layout, or the standard Unicode one?
    pub fn variant(&self) -> Variant {
        self.ndb.info.variant
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pst::ndb::FileSource;

    fn sample(name: &str) -> Option<Pst> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../_work/pst_samples").join(name);
        p.is_file().then(|| Pst::open(Box::new(FileSource::open(&p).unwrap())).unwrap())
    }

    #[test]
    fn folders_messages_recipients_and_attachments_read_from_real_files() {
        // an Outlook 2013 offline file in the 4096-byte-page layout (compressed blocks): the tree follows the hierarchy tables
        let Some(mut ost) = sample("example-2013.ost") else { return };
        let folders = ost.folders();
        let inbox = folders.iter().find(|f| f.path == "Root - Mailbox/IPM_SUBTREE/Inbox").expect("the Inbox is found by its path");
        assert_eq!(inbox.messages, 2);
        assert!(folders.iter().any(|f| f.path == "Root - Mailbox/IPM_SUBTREE/Inbox/Testing/Sampler"));
        let first = ost.message_nids(inbox.nid, false)[0];
        let m = ost.read_message(first).unwrap();
        assert!(!m.subject.is_empty() && !m.recipients.is_empty());
        // an ANSI file with an attachment
        let Some(mut ansi) = sample("pstsdk-sample2.pst") else { return };
        assert_eq!(ansi.info().variant, Variant::Ansi);
        let f = ansi.folders();
        let folder = f.iter().find(|f| f.messages == 1 && !f.search_folder).unwrap();
        let first = ansi.message_nids(folder.nid, false)[0];
        let m = ansi.read_message(first).unwrap();
        assert_eq!(m.subject, "Here is a sample message");
        assert_eq!(m.attachments.len(), 1);
        assert!(matches!(&m.attachments[0].data, AttachData::Bytes(b) if b.len() == 93_142));
    }

    #[test]
    fn deleted_messages_are_recovered_from_unused_space_with_their_folders() {
        let Some(mut ost) = sample("example-2013.ost") else { return };
        let folders = ost.folders();
        let found = ost.recover_deleted(&mut |_, _| true).unwrap();
        let subjects: Vec<String> = found.iter().map(|(nid, _)| ost.read_message(*nid).unwrap().subject).collect();
        for want in ["Test 3", "FW: Test 2", "Test 2", "Test1", "Test Attachment"] {
            assert!(subjects.iter().any(|s| s == want), "{want} not recovered: {subjects:?}");
        }
        let (nid, parent) = *found.iter().find(|(n, _)| ost.read_message(*n).unwrap().subject == "Test Attachment").unwrap();
        assert!(folders.iter().any(|f| f.nid == parent && f.path == "Root - Mailbox/IPM_SUBTREE/Inbox/Testing/Sampler"));
        let m = ost.read_message(nid).unwrap();
        assert!(m.recovered && ost.is_recovered(nid) && m.attachments.len() == 2);
        // a live message is never reported as recovered
        let live = folders.iter().find(|f| f.path.ends_with("/Inbox")).map(|f| f.nid).unwrap();
        let live_nid = ost.message_nids(live, false)[0];
        assert!(!ost.read_message(live_nid).unwrap().recovered);
    }
}
