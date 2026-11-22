//! File-type signature table (header "magic" bytes) and the extensions each type normally uses.

pub struct Sig {
    pub name: &'static str,
    pub category: &'static str,
    /// Primary pattern.
    pub offset: usize,
    pub magic: &'static [u8],
    /// Optional second pattern that must also match.
    pub also: Option<(usize, &'static [u8])>,
    /// Lower-case extensions without the dot.
    pub exts: &'static [&'static str],
}

const fn s(
    name: &'static str,
    category: &'static str,
    offset: usize,
    magic: &'static [u8],
    exts: &'static [&'static str],
) -> Sig {
    Sig { name, category, offset, magic, also: None, exts }
}

const fn s2(
    name: &'static str,
    category: &'static str,
    offset: usize,
    magic: &'static [u8],
    also: (usize, &'static [u8]),
    exts: &'static [&'static str],
) -> Sig {
    Sig { name, category, offset, magic, also: Some(also), exts }
}

/// Order matters: the first matching entry wins, so specific patterns precede generic ones.
pub static SIGS: &[Sig] = &[
    // Images
    s("JPEG image", "Picture", 0, &[0xFF, 0xD8, 0xFF], &["jpg", "jpeg", "jpe", "jfif"]),
    s("PNG image", "Picture", 0, &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A], &["png"]),
    s("GIF image", "Picture", 0, b"GIF87a", &["gif"]),
    s("GIF image", "Picture", 0, b"GIF89a", &["gif"]),
    s2("BMP image", "Picture", 0, b"BM", (6, &[0, 0, 0, 0]), &["bmp", "dib"]),
    s("TIFF image (LE)", "Picture", 0, &[b'I', b'I', 0x2A, 0x00], &["tif", "tiff", "dng", "nef", "cr2", "arw"]),
    s("TIFF image (BE)", "Picture", 0, &[b'M', b'M', 0x00, 0x2A], &["tif", "tiff"]),
    s2("WebP image", "Picture", 0, b"RIFF", (8, b"WEBP"), &["webp"]),
    s("Windows icon", "Picture", 0, &[0, 0, 1, 0], &["ico"]),
    s("Windows cursor", "Picture", 0, &[0, 0, 2, 0], &["cur"]),
    s("Photoshop document", "Picture", 0, b"8BPS", &["psd"]),
    s2("HEIF image", "Picture", 4, b"ftyp", (8, b"heic"), &["heic", "heif"]),
    s2("HEIF image", "Picture", 4, b"ftyp", (8, b"mif1"), &["heic", "heif"]),
    // Audio / video
    s2("WAV audio", "Audio", 0, b"RIFF", (8, b"WAVE"), &["wav"]),
    s2("AVI video", "Video", 0, b"RIFF", (8, b"AVI "), &["avi"]),
    s("MPEG-4 / QuickTime", "Video", 4, b"ftyp", &["mp4", "m4a", "m4v", "mov", "3gp", "3g2", "f4v", "qt"]),
    s("Matroska / WebM", "Video", 0, &[0x1A, 0x45, 0xDF, 0xA3], &["mkv", "webm", "mka"]),
    s("Ogg container", "Audio", 0, b"OggS", &["ogg", "oga", "ogv", "opus"]),
    s("FLAC audio", "Audio", 0, b"fLaC", &["flac"]),
    s("MP3 audio (ID3)", "Audio", 0, b"ID3", &["mp3"]),
    s("MP3 audio", "Audio", 0, &[0xFF, 0xFB], &["mp3"]),
    // Documents
    s("PDF document", "Document", 0, b"%PDF-", &["pdf"]),
    s("PostScript", "Document", 0, b"%!PS", &["ps", "eps"]),
    s("RTF document", "Document", 0, b"{\\rtf", &["rtf"]),
    s(
        "OLE2 compound file",
        "Document",
        0,
        &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
        &["doc", "xls", "ppt", "msg", "msi", "vsd", "pub", "mpp", "db", "dot", "xlt", "pot", "wps", "suo"],
    ),
    // Archives
    s(
        "ZIP archive",
        "Archive",
        0,
        b"PK\x03\x04",
        &[
            "zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "dotx", "xltx", "potx", "odt", "ods", "odp", "jar",
            "apk", "epub", "xpi", "vsix", "nupkg", "zipx", "kmz", "war", "ear", "appx", "msix", "xps", "vsdx", "crx",
        ],
    ),
    s("ZIP archive (empty)", "Archive", 0, b"PK\x05\x06", &["zip", "docx", "xlsx", "pptx", "jar"]),
    s("RAR archive", "Archive", 0, b"Rar!\x1A\x07", &["rar"]),
    s("7-Zip archive", "Archive", 0, &[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C], &["7z"]),
    s("gzip archive", "Archive", 0, &[0x1F, 0x8B], &["gz", "tgz", "gzip", "svgz"]),
    s("bzip2 archive", "Archive", 0, b"BZh", &["bz2", "tbz2", "tbz"]),
    s("xz archive", "Archive", 0, &[0xFD, b'7', b'z', b'X', b'Z', 0x00], &["xz", "txz"]),
    s("Zstandard archive", "Archive", 0, &[0x28, 0xB5, 0x2F, 0xFD], &["zst"]),
    s("tar archive", "Archive", 257, b"ustar", &["tar"]),
    s("Cabinet archive", "Archive", 0, b"MSCF", &["cab"]),
    s("Windows imaging (WIM)", "Archive", 0, b"MSWIM\0\0\0", &["wim", "esd", "swm"]),
    s("ISO 9660 image", "Disk image", 0x8001, b"CD001", &["iso"]),
    s("EnCase E01 image", "Disk image", 0, &[b'E', b'V', b'F', 0x09, 0x0D, 0x0A, 0xFF, 0x00], &["e01", "ex01", "l01"]),
    s("VHD image", "Disk image", 0, b"conectix", &["vhd"]),
    s("VHDX image", "Disk image", 0, b"vhdxfile", &["vhdx"]),
    s("VMDK image", "Disk image", 0, b"KDMV", &["vmdk"]),
    // Executables / system
    s("Windows executable (PE)", "Executable", 0, b"MZ", &[
        "exe", "dll", "sys", "scr", "ocx", "drv", "cpl", "efi", "mui", "ax", "tsp", "mun", "winmd", "acm", "rll", "node",
        "fon", "tlb", "olb", "rs", "pyd", "xll", "aaw", "ime", "vdm", "msstyles", "com",
    ]),
    s("ELF executable", "Executable", 0, &[0x7F, b'E', b'L', b'F'], &["elf", "so", "o", "ko", "axf", "out"]),
    s("Mach-O executable", "Executable", 0, &[0xCF, 0xFA, 0xED, 0xFE], &["dylib", "bundle", "o"]),
    s("Mach-O executable", "Executable", 0, &[0xCE, 0xFA, 0xED, 0xFE], &["dylib", "bundle", "o"]),
    s("Java class", "Executable", 0, &[0xCA, 0xFE, 0xBA, 0xBE], &["class"]),
    s("Dalvik executable", "Executable", 0, b"dex\n", &["dex"]),
    // Windows Update delta files (4-byte CRC, then "PA30"); named after the file they patch, so any extension fits.
    s("Windows delta patch (PA30)", "System", 4, b"PA30", &["*"]),
    s("Windows shortcut (LNK)", "System", 0, &[0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0], &["lnk"]),
    s("Windows prefetch", "System", 4, b"SCCA", &["pf"]),
    s("Windows prefetch (compressed)", "System", 0, b"MAM\x04", &["pf"]),
    s("Windows registry hive", "System", 0, b"regf", &["dat", "hiv", "hve", "reg", "log1", "log2"]),
    s("Windows event log (EVTX)", "System", 0, b"ElfFile\0", &["evtx"]),
    s("ESE database", "Database", 4, &[0xEF, 0xCD, 0xAB, 0x89], &["edb", "dat", "jdb", "mdb"]),
    s("SQLite database", "Database", 0, b"SQLite format 3\0", &["sqlite", "sqlite3", "db", "db3", "sqlitedb", "sdb"]),
    s("Outlook data file (PST/OST)", "Email", 0, b"!BDN", &["pst", "ost"]),
    s("Binary property list", "System", 0, b"bplist00", &["plist"]),
    // Fonts
    s("TrueType font", "Font", 0, &[0, 1, 0, 0, 0], &["ttf", "ttc"]),
    s("OpenType font", "Font", 0, b"OTTO", &["otf"]),
    s("WOFF font", "Font", 0, b"wOFF", &["woff"]),
    s("WOFF2 font", "Font", 0, b"wOF2", &["woff2"]),
    // Markup that has a fixed prologue
    s(
        "XML document",
        "Text",
        0,
        b"<?xml",
        &[
            "xml", "xsl", "xslt", "svg", "config", "manifest", "xaml", "rss", "atom", "plist", "csproj", "vcxproj", "resx",
            "props", "targets", "xsd", "wsdl", "mum", "xbf", "settings", "gpx", "kml", "vcproj", "nuspec", "library-ms",
        ],
    ),
];

/// Extensions too generic to tell us anything about expected content.
pub const AMBIGUOUS_EXTS: &[&str] = &["dat", "db", "bin", "tmp", "log", "cache", "data", "old", "bak", "temp", "out", "o"];

/// Name of the first type whose normal extensions include `ext`, if any.
pub fn expected_for_ext(ext: &str) -> Option<&'static str> {
    if ext.is_empty() || AMBIGUOUS_EXTS.contains(&ext) {
        return None;
    }
    SIGS.iter().find(|g| g.category != "Text" && g.exts.contains(&ext)).map(|g| g.name)
}

fn matches_at(head: &[u8], offset: usize, magic: &[u8]) -> bool {
    head.len() >= offset + magic.len() && &head[offset..offset + magic.len()] == magic
}

/// First signature matching the start of `head`.
pub fn detect(head: &[u8]) -> Option<&'static Sig> {
    SIGS.iter().find(|g| matches_at(head, g.offset, g.magic) && g.also.is_none_or(|(o, m)| matches_at(head, o, m)))
}
