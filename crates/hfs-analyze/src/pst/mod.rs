//! Outlook PST / OST files ([MS-PST]): the node database, the lists/tables/properties layer, the messaging layer, and
//! the conversion of a message to an RFC 5322 text (`eml`) so the rest of the mail code can treat it like any other mail.

pub mod eml;
pub mod ltp;
pub mod msg;
pub mod ndb;
pub mod rtf;
