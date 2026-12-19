// `protocol` must be a string literal naming the proof system.
use soroban_zk_std::zk_verifier;

pub struct Verifier;

#[zk_verifier(protocol = 16, vk = VK)]
impl Verifier {}

fn main() {}
