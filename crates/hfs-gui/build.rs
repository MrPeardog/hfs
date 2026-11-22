//! Windows resources: the program icon and the version information shown in File Explorer's Properties.

fn main() {
    println!("cargo:rerun-if-changed=../../installer/hfs.ico");
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../installer/hfs.ico");
        res.set("ProductName", "HFS - Hurst Forensic Suite");
        res.set("FileDescription", "HFS - Hurst Forensic Suite");
        res.set("LegalCopyright", "HFS beta");
        if let Err(e) = res.compile() {
            println!("cargo:warning=could not embed the Windows resources: {e}");
        }
    }
}
