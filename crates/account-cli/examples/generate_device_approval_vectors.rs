#[path = "../tests/support/device_vectors.rs"]
mod device_vectors;

fn main() {
    print!("{}", device_vectors::generate());
}
