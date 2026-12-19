// #[zk_verifier] requires an explicit `protocol = "groth16"`.
use soroban_zk_std::zk_verifier;

pub struct Verifier;

#[zk_verifier(vk = VK, anti_replay = true)]
impl Verifier {}

fn main() {}
