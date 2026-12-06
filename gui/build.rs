// Embeds the icon and version information in the Windows executable.
fn main() {
    println!("cargo:rerun-if-env-changed=ESIGN_VERSION");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = std::env::var("ESIGN_VERSION").unwrap_or_else(|_| "dev".into());
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../packaging/windows/icon.ico")
        .set("ProductName", "PoliNetwork eSign")
        .set("FileDescription", "PoliNetwork eSign")
        .set("CompanyName", "PoliNetwork APS")
        .set("LegalCopyright", "PoliNetwork APS")
        .set("ProductVersion", &version)
        .set("OriginalFilename", "PoliNetwork eSign.exe");
    if let Err(e) = res.compile() {
        panic!("embedding the Windows resources: {e}");
    }
}
