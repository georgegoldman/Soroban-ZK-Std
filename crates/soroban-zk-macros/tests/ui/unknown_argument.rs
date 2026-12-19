// Unknown keys must be rejected at the offending argument's span.
use soroban_zk_std::zk_verifier;

pub struct Verifier;

#[zk_verifier(protocol = "groth16", vk = VK, proofs = true)]
impl Verifier {}

fn main() {}
