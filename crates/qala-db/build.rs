// sqlx::migrate! SQL dosyalarını derlemeye gömer; dosya değişince yeniden derlensin.
fn main() {
    println!("cargo:rerun-if-changed=../../migrations/meta");
}
