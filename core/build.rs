// Public-source compatibility: deployment sign-in public keys are never
// distributed in the repository. Copy them into OUT_DIR only when they exist
// locally; otherwise write an empty placeholder so callers can supply
// ANYSHARE_SIGNIN_PUBLIC_KEY or a packaged key file at runtime.
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR not set");
    for (file, out_name) in [
        ("../anyshare_bidir_sync/assets/signin-web-public.pem", "signin-web-public.pem"),
        ("../anyshare_bidir_sync/assets/signin-public.pem", "signin-public.pem"),
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
        println!("cargo:rerun-if-changed={}", path.display());
        let contents = std::fs::read_to_string(&path).unwrap_or_default();
        std::fs::write(Path::new(&out_dir).join(out_name), contents).expect("write embedded key");
    }
}
