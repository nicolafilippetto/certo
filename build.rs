fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-env-changed=CERTO_UPDATE_PUBKEY");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut r = winresource::WindowsResource::new();
        r.set_icon("assets/icon.ico")
            .set("ProductName", "Certo")
            .set("FileDescription", "Certo - verifica certificati")
            .set("OriginalFilename", "certo.exe");
        r.compile().expect("risorse Windows");
    }
}
