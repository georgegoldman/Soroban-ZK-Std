// `method` must be a string literal holding a valid Rust identifier.
use soroban_zk_std::zk_verifier;

pub struct Verifier;

#[zk_verifier(protocol = "groth16", vk = VK, method = "not an ident")]
impl Verifier {}

fn main() {}
