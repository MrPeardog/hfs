//! File counts by type: how many files have each extension (what the name says) and each detected signature (what the
//! header bytes say, from the signature analysis that runs with Process > Scan). Choosing a row lists those files.

use std::path::Path;

use hfs_case::SqlValue;

use crate::data::{self, Result};
use crate::file_filters::{add_scope, EXT, FROM};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Extension,
    Signature,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Extension => "extension",
            Kind::Signature => "signature",
        }
    }
}

/// What an empty key is called in the list.
pub fn shown(kind: Kind, key: &str) -> String {
    match (kind, key.is_empty()) {
        (Kind::Extension, true) => "(no extension)".to_string(),
        (Kind::Signature, true) => "(no signature result)".to_string(),
        (Kind::Extension, false) => format!(".{key}"),
        (Kind::Signature, false) => key.to_string(),
    }
}

pub struct TypeRow {
    pub key: String,
    pub count: i64,
    pub bytes: i64,
}

fn key_expr(kind: Kind) -> &'static str {
    match kind {
        Kind::Extension => EXT,
        Kind::Signature => "COALESCE(h.sig_type,'')",
    }
}

/// Files per type in one volume (or all), most files first. `scope` limits it to a folder and below.
pub fn counts(case: &Path, volume: Option<i64>, scope: &str, show_deleted: bool, kind: Kind) -> Result<Vec<TypeRow>> {
    let k = key_expr(kind);
    let mut sql = format!("SELECT {k} AS k, count(*), COALESCE(SUM(f.size),0) {FROM} WHERE f.is_dir=0");
    let mut params = Vec::new();
    if let Some(v) = volume {
        params.push(SqlValue::Integer(v));
        sql.push_str(" AND f.volume_id=?1");
    }
    add_scope(&mut sql, &mut params, scope);
    if !show_deleted {
        sql.push_str(" AND f.deleted=0");
    }
    sql.push_str(" GROUP BY k ORDER BY count(*) DESC, k");
    Ok(data::run(case, &sql, &params)?.iter().map(|r| TypeRow { key: data::text(&r[0]), count: data::int(&r[1]), bytes: data::int(&r[2]) }).collect())
}

/// The files of one type, by path.
pub fn files_query(volume: Option<i64>, scope: &str, show_deleted: bool, kind: Kind, key: &str) -> data::ListQuery {
    let mut sql = format!("{FROM} WHERE f.is_dir=0");
    let mut params = Vec::new();
    if let Some(v) = volume {
        params.push(SqlValue::Integer(v));
        sql.push_str(" AND f.volume_id=?1");
    }
    add_scope(&mut sql, &mut params, scope);
    params.push(SqlValue::Text(key.to_string()));
    sql.push_str(&format!(" AND {}=?{}", key_expr(kind), params.len()));
    if !show_deleted {
        sql.push_str(" AND f.deleted=0");
    }
    data::ListQuery { from_where: sql, params, order: "f.path COLLATE NOCASE" }
}

/// The cached counts for the picker, valid for one volume / folder / deleted setting / kind.
#[derive(Default)]
pub struct Counts {
    key: Option<(Option<i64>, String, bool, Option<Kind>)>,
    pub rows: Vec<TypeRow>,
    pub error: String,
}

impl Counts {
    pub fn invalidate(&mut self) {
        self.key = None;
    }

    pub fn ensure(&mut self, case: &Path, volume: Option<i64>, scope: &str, show_deleted: bool, kind: Kind) {
        let want = (volume, scope.to_string(), show_deleted, Some(kind));
        if self.key.as_ref() == Some(&want) {
            return;
        }
        match counts(case, volume, scope, show_deleted, kind) {
            Ok(r) => {
                self.rows = r;
                self.error.clear();
            }
            Err(e) => {
                self.rows.clear();
                self.error = e;
            }
        }
        self.key = Some(want);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("hfs_ftypes_{}_{:?}", std::process::id(), std::thread::current().id()).replace(['(', ')', ' '], "_"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.hfscase");
        let _ = std::fs::remove_file(&path);
        drop(hfs_case::Case::create(&path, "t", "e").unwrap());
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "INSERT INTO evidence(id,label,path,format,size_bytes,added_at) VALUES (1,'L','x','E01',1,'t');
             INSERT INTO volumes(id,evidence_id,idx,scheme,start_lba,sectors,fs) VALUES (1,1,3,'GPT',0,0,'NTFS');
             INSERT INTO files(id,volume_id,record,seq,parent,name,path,is_dir,deleted,size) VALUES
               (1,1,10,1,5,'a.JPG','Users/a.JPG',0,0,100),
               (2,1,11,1,5,'b.jpg','Users/b.jpg',0,0,200),
               (3,1,12,1,5,'film.mpg','Other/film.mpg',0,0,5000),
               (4,1,13,1,5,'gone.jpg','Users/gone.jpg',0,1,50),
               (5,1,14,1,5,'README','Users/README',0,0,10),
               (6,1,15,1,5,'Users','Users',1,0,0);
             INSERT INTO hashes(file_id,stream,status,sig_type,hashed_at) VALUES
               (1,'','Match','JPEG image','t'), (2,'','MISMATCH','PNG image','t'), (3,'','Match','MPEG video','t');",
        )
        .unwrap();
        path
    }

    fn n(rows: &[TypeRow], k: &str) -> i64 {
        rows.iter().find(|r| r.key == k).map_or(0, |r| r.count)
    }

    #[test]
    fn extensions_are_counted_case_blind_and_folders_and_deleted_files_are_left_out() {
        let p = case();
        let r = counts(&p, Some(1), "", false, Kind::Extension).unwrap();
        assert_eq!((n(&r, "jpg"), n(&r, "mpg"), n(&r, "")), (2, 1, 1));
        assert_eq!(r[0].key, "jpg", "most files first");
        assert_eq!(r[0].bytes, 300);
        assert_eq!(n(&counts(&p, Some(1), "", true, Kind::Extension).unwrap(), "jpg"), 3);
        assert_eq!(n(&counts(&p, Some(1), "Users", false, Kind::Extension).unwrap(), "mpg"), 0);
    }

    #[test]
    fn signatures_count_what_the_header_says_and_each_count_lists_the_same_files() {
        let p = case();
        let r = counts(&p, Some(1), "", false, Kind::Signature).unwrap();
        assert_eq!((n(&r, "JPEG image"), n(&r, "PNG image"), n(&r, "MPEG video")), (1, 1, 1));
        assert_eq!(n(&r, ""), 1, "README has no signature result (the deleted file is hidden)");
        for kind in [Kind::Extension, Kind::Signature] {
            for row in counts(&p, Some(1), "", false, kind).unwrap() {
                let q = files_query(Some(1), "", false, kind, &row.key);
                assert_eq!(q.count(&p).unwrap() as i64, row.count, "{kind:?} {}", row.key);
            }
        }
        let q = files_query(Some(1), "", false, Kind::Extension, "jpg");
        let paths: Vec<String> = q.page(&p, 0, 10).unwrap().into_iter().map(|f| f.path).collect();
        assert_eq!(paths, vec!["Users/a.JPG", "Users/b.jpg"]);
        assert_eq!(files_query(None, "Nowhere", false, Kind::Extension, "mpg").count(&p).unwrap(), 1, "all volumes ignores the folder");
    }
}
