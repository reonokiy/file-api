//! Main `file-api` server binary (`serve | worker | migrate | seed | export-openapi`).
//!
//! Full implementation lives in Wave 2.

fn main() -> anyhow::Result<()> {
    let embed_ui = cfg!(feature = "embed-ui");
    println!("file-api server scaffold (embed-ui={embed_ui})");
    Ok(())
}
