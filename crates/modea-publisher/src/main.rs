//! `zkpof-publish` — see `zk_pof_modea_publisher::USAGE`.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match zk_pof_modea_publisher::run(&args) {
        Ok(out) => print!("{out}"),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
    }
}
