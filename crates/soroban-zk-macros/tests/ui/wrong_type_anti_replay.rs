// `anti_replay` only accepts `true` or `false`.
use soroban_zk_std::zk_verifier;

pub struct Verifier;

#[zk_verifier(protocol = "groth16", vk = VK, anti_replay = "yes")]
impl Verifier {}

fn main() {}
