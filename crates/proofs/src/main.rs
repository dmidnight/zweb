use std::io::{self, Read};
fn main() -> io::Result<()> {
    let mut command = String::new();
    io::stdin()
        .take(96 * 1024 + 1)
        .read_to_string(&mut command)?;
    match zweb_proofs::execute(&command) {
        Ok(v) => println!("{v}"),
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(1)
        }
    }
    Ok(())
}
