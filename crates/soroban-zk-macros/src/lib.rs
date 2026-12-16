//! Procedural macros for [`soroban-zk-std`](https://docs.rs/soroban-zk-std).
//!
//! Use them through `soroban_zk_std` (they are re-exported behind its
//! default-on `macros` feature); the generated code refers to
//! `::soroban_zk_std` and `::soroban_sdk`, so both crates must be direct
//! dependencies of the calling crate.
//!
//! * [`include_snarkjs_vk!`] – embed a SnarkJS `verification_key.json` as a
//!   validated, zero-heap `const Groth16VerifyingKey<'static>`.
//! * [`snarkjs_vk!`] – the same, from an inline JSON string literal.
//! * [`#[zk_verifier]`](macro@zk_verifier) – turn an `impl` block into a
//!   Soroban `#[contractimpl]` exposing typed Groth16 verification entry
//!   points that emit structured events and (optionally) enforce anti-replay.
//!
//! # Verifying-key input format
//!
//! `include_snarkjs_vk!` and `snarkjs_vk!` accept the JSON written by
//! `snarkjs zkey export verificationkey`. The root must be an object with:
//!
//! * `vk_alpha_1` – G1 point `[x, y, "1"]` (the z coordinate may be omitted).
//! * `vk_beta_2`, `vk_gamma_2`, `vk_delta_2` – G2 point
//!   `[[x.c0, x.c1], [y.c0, y.c1], ["1", "0"]]` (the z coordinate may be
//!   omitted). G2 coordinates stay in SnarkJS `[c0, c1]` order; they must not
//!   be pre-swapped into EIP-197 `[c1, c0]` order.
//! * `IC` – non-empty array of G1 points (at least `IC[0]`).
//! * `nPublic` (optional) – when present, must equal `IC.len() - 1`.
//! * `protocol` (optional) – when present, must be `"groth16"`.
//! * `curve` (optional) – when present, must be `"bn128"` or `"bn254"`.
//!
//! Coordinates may be decimal strings (SnarkJS default), `0x` / `0X` hex
//! strings, or non-negative JSON integers. Every coordinate must be a
//! canonical BN254 base-field element (strictly less than `p`). Points must be
//! affine (z = `"1"` for G1, z = `["1", "0"]` for G2); points at infinity
//! are rejected.
//!
//! # Validation
//!
//! All validation happens at compile time:
//!
//! * Each G1 point must satisfy `y² = x³ + 3` on BN254 (G1 has cofactor 1,
//!   so this also proves prime-order subgroup membership).
//! * Each G2 point must lie on the sextic twist **and** in the prime-order
//!   subgroup (`[r]P = O`).
//! * Malformed JSON, non-canonical field elements, off-curve points and G2
//!   points outside the prime-order subgroup are reported as
//!   `compile_error!` diagnostics pointing at the macro argument.
//!
//! # Generated-code requirements
//!
//! The generated code refers to `::soroban_zk_std` and `::soroban_sdk`, so both
//! crates must be direct dependencies of the calling crate.
//!
//! # Compile-time errors
//!
//! Every macro reports problems as a `compile_error!` at the relevant span
//! (the path literal, JSON literal, or attribute argument). See each macro's
//! documentation for its full list of diagnostics.

mod curve;
mod snarkjs;

use proc_macro::TokenStream;
use proc_macro2::Span;
use quote::{format_ident, quote};
use syn::parse::{Parse, ParseStream};
use syn::punctuated::Punctuated;
use syn::{parse_macro_input, Expr, ExprLit, ItemImpl, Lit, LitStr, MetaNameValue, Token};

/// Embeds a SnarkJS Groth16 `verification_key.json` as a compile-time
/// constant.
///
/// # Input format
///
/// One string literal: the path to a SnarkJS verifying-key JSON file. The
/// path is resolved relative to the `CARGO_MANIFEST_DIR` of the crate that
/// invokes the macro (like `include_str!` from the crate root).
///
/// The JSON schema and validation rules are described in the
/// [crate-level documentation](crate#verifying-key-input-format): the file must
/// contain `vk_alpha_1`, `vk_beta_2`, `vk_gamma_2`, `vk_delta_2` and a
/// non-empty `IC` array, with optional `nPublic`, `protocol` and `curve`
/// fields. Every G1 point is checked to be on BN254 (cofactor 1, so this implies
/// subgroup membership) and every G2 point is checked to be on the twist
/// **and** in the prime-order subgroup (`[r]P == O`).
///
/// # Expansion
///
/// The macro expands to a `const`-evaluable block expression of type
/// `::soroban_zk_std::Groth16VerifyingKey<'static>`:
///
/// ```text
/// {
///     const _: &[u8] = ::core::include_bytes!("<absolute path to the JSON>");
///     const __SOROBAN_ZK_VK: ::soroban_zk_std::Groth16VerifyingKey<'static> =
///         ::soroban_zk_std::Groth16VerifyingKey {
///             alpha_g1: ::soroban_zk_std::__private::G1Affine { x: ..., y: ... },
///             beta_g2:  ::soroban_zk_std::G2Affine { x: (..), y: (..) },
///             gamma_g2: ::soroban_zk_std::G2Affine { x: (..), y: (..) },
///             delta_g2: ::soroban_zk_std::G2Affine { x: (..), y: (..) },
///             ic: &[...],
///         };
///     __SOROBAN_ZK_VK
/// }
/// ```
///
/// Field values are emitted as
/// `::soroban_zk_std::__private::u256::from_words(hi, lo)` calls. The `ic`
/// slice is a promoted `'static` constant, so the key lives in read-only data
/// with zero heap allocation and no storage read at runtime. The
/// `include_bytes!` line makes Cargo rebuild the caller when the JSON file
/// changes.
///
/// # Compile-time errors
///
/// Each error is reported as a `compile_error!` at the path literal:
///
/// * `CARGO_MANIFEST_DIR` is not set (build outside Cargo).
/// * The file cannot be read.
/// * The JSON is malformed or is not an object.
/// * A required field (`vk_alpha_1`, `vk_beta_2`, `vk_gamma_2`, `vk_delta_2`,
///   `IC`) is missing, or its shape is wrong (not an array, wrong coordinate
///   count, non-affine z coordinate).
/// * `protocol` is present and is not `"groth16"`, or `curve` is present and is
///   not `"bn128"` / `"bn254"`.
/// * A coordinate is not a non-negative integer or is not canonical (`>= p`).
/// * A G1 point is not on the BN254 curve.
/// * A G2 point is not on the twist (for example because `c0`/`c1` were
///   swapped) or is on the twist but not in the prime-order subgroup.
/// * `IC` is empty, or `nPublic` does not equal `IC.len() - 1`.
///
/// Messages are prefixed with `include_snarkjs_vk!("<path>")`.
///
/// # Example
///
/// ```
/// use soroban_zk_std::{include_snarkjs_vk, Groth16VerifyingKey};
///
/// pub const MY_VK: Groth16VerifyingKey<'static> =
///     include_snarkjs_vk!("tests/fixtures/verification_key.json");
///
/// assert_eq!(MY_VK.ic.len(), 2);
/// ```
///
/// In a contract crate, the path is relative to that crate's manifest
/// directory, so replace the fixture path with the path to your own
/// `verification_key.json` (for example `"circuits/verification_key.json"`).
#[proc_macro]
pub fn include_snarkjs_vk(input: TokenStream) -> TokenStream {
    let lit = parse_macro_input!(input as LitStr);
    let rel = lit.value();
    let base = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(dir) => std::path::PathBuf::from(dir),
        Err(_) => {
            return error(
                lit.span(),
                "include_snarkjs_vk!: CARGO_MANIFEST_DIR is not set; build with cargo",
            )
        }
    };
    let path = base.join(&rel);
    let json = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            return error(
                lit.span(),
                &format!("include_snarkjs_vk!: failed to read SnarkJS verifying key `{rel}`: {e}"),
            )
        }
    };
    match snarkjs::parse(&json) {
        Ok(vk) => vk.to_tokens(path.to_str().filter(|p| !p.is_empty())).into(),
        Err(msg) => error(
            lit.span(),
            &format!("include_snarkjs_vk!(\"{rel}\"): {msg}"),
        ),
    }
}

/// Like [`include_snarkjs_vk!`], but takes the SnarkJS verifying-key JSON as
/// an inline string literal (handy for tests and generated code).
///
/// # Input format
///
/// One string literal containing the full SnarkJS verifying-key JSON. It uses
/// the same schema and validation rules as [`include_snarkjs_vk!`] (see the
/// [crate-level documentation](crate#verifying-key-input-format)); no file is
/// read, so `CARGO_MANIFEST_DIR` is not needed and Cargo does not track any
/// external file for rebuilds.
///
/// # Expansion
///
/// The macro expands to the same `const`-evaluable block expression of type
/// `::soroban_zk_std::Groth16VerifyingKey<'static>` as
/// [`include_snarkjs_vk!`], without the `include_bytes!` rebuild-tracking line:
///
/// ```text
/// {
///     const __SOROBAN_ZK_VK: ::soroban_zk_std::Groth16VerifyingKey<'static> =
///         ::soroban_zk_std::Groth16VerifyingKey { alpha_g1: ..., /* ... */ ic: &[...] };
///     __SOROBAN_ZK_VK
/// }
/// ```
///
/// # Compile-time errors
///
/// All parse and validation errors listed for [`include_snarkjs_vk!`] apply
/// here as well (except the file-read and `CARGO_MANIFEST_DIR` errors, since
/// no file is read). Each error is reported as a `compile_error!` at the JSON
/// string literal and prefixed with `snarkjs_vk!: `.
///
/// # Example
///
/// ```
/// use soroban_zk_std::{snarkjs_vk, Groth16VerifyingKey};
///
/// const VK: Groth16VerifyingKey<'static> = snarkjs_vk!(
/// # r#"
/// # {
/// #   "protocol": "groth16",
/// #   "curve": "bn128",
/// #   "nPublic": 1,
/// #   "vk_alpha_1": [
/// #     "2723017885959577139846409629233673235465443084685983180250962670915555926548",
/// #     "927786175644344337428950534234251389603001735674482913414255215086625245976",
/// #     "1"
/// #   ],
/// #   "vk_beta_2": [
/// #     [
/// #       "13293046977065809164690836973110343273988881779736907983207278463084057143136",
/// #       "9593926495024444338070444693489285179025068235408308150556040879917322574648"
/// #     ],
/// #     [
/// #       "2360042921610897987834613800177307884528146832261745366936123307131787230504",
/// #       "17894384242669851717657116020338500916286817347897459708323108099348771941657"
/// #     ],
/// #     [
/// #       "1",
/// #       "0"
/// #     ]
/// #   ],
/// #   "vk_gamma_2": [
/// #     [
/// #       "10857046999023057135944570762232829481370756359578518086990519993285655852781",
/// #       "11559732032986387107991004021392285783925812861821192530917403151452391805634"
/// #     ],
/// #     [
/// #       "8495653923123431417604973247489272438418190587263600148770280649306958101930",
/// #       "4082367875863433681332203403145435568316851327593401208105741076214120093531"
/// #     ],
/// #     [
/// #       "1",
/// #       "0"
/// #     ]
/// #   ],
/// #   "vk_delta_2": [
/// #     [
/// #       "7586060876759842589974243535542282524358693433851793589660124339866400666066",
/// #       "13699189236763368316958798654197107670420164181148403207852918929034951918690"
/// #     ],
/// #     [
/// #       "14413015738920562811074035205582071716786513374865421521708011652018731455038",
/// #       "9818773207968141320025566030767653144057648123119037475311225647893268750069"
/// #     ],
/// #     [
/// #       "1",
/// #       "0"
/// #     ]
/// #   ],
/// #   "IC": [
/// #     [
/// #       "4554571794581847001910623555141523713814926064077362068271170709607359339680",
/// #       "9475496936142712856430915483019754925898400500799930061218657469801255127812",
/// #       "1"
/// #     ],
/// #     [
/// #       "6619816281257676256421485874466513728863275958585468812559468658298227299444",
/// #       "5340874550882671179387659974120851615201753938696486115038620741464055302679",
/// #       "1"
/// #     ]
/// #   ]
/// # }
/// # "#
/// );
///
/// assert_eq!(VK.ic.len(), 2);
/// ```
#[proc_macro]
pub fn snarkjs_vk(input: TokenStream) -> TokenStream {
    let lit = parse_macro_input!(input as LitStr);
    match snarkjs::parse(&lit.value()) {
        Ok(vk) => vk.to_tokens(None).into(),
        Err(msg) => error(lit.span(), &format!("snarkjs_vk!: {msg}")),
    }
}

fn error(span: Span, msg: &str) -> TokenStream {
    syn::Error::new(span, msg).to_compile_error().into()
}

/// Arguments of `#[zk_verifier(...)]`.
struct VerifierArgs {
    vk: Expr,
    anti_replay: bool,
    method: syn::Ident,
}

impl Parse for VerifierArgs {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let pairs = Punctuated::<MetaNameValue, Token![,]>::parse_terminated(input)?;
        let mut protocol: Option<LitStr> = None;
        let mut vk: Option<Expr> = None;
        let mut anti_replay = false;
        let mut method = format_ident!("verify_proof");

        for nv in pairs {
            let key = nv
                .path
                .get_ident()
                .map(ToString::to_string)
                .unwrap_or_default();
            match key.as_str() {
                "protocol" => protocol = Some(lit_str(&nv.value, "protocol")?),
                "vk" => vk = Some(nv.value),
                "anti_replay" => match &nv.value {
                    Expr::Lit(ExprLit {
                        lit: Lit::Bool(b), ..
                    }) => anti_replay = b.value,
                    other => {
                        return Err(syn::Error::new_spanned(
                            other,
                            "`anti_replay` must be `true` or `false`",
                        ))
                    }
                },
                "method" => {
                    let s = lit_str(&nv.value, "method")?;
                    method = syn::parse_str::<syn::Ident>(&s.value()).map_err(|_| {
                        syn::Error::new(s.span(), "`method` must be a valid Rust identifier")
                    })?;
                }
                _ => {
                    return Err(syn::Error::new_spanned(
                        &nv.path,
                        "unknown zk_verifier argument; expected `protocol`, `vk`, `anti_replay` or `method`",
                    ))
                }
            }
        }

        let protocol = protocol.ok_or_else(|| {
            syn::Error::new(
                Span::call_site(),
                "zk_verifier requires `protocol = \"groth16\"`",
            )
        })?;
        if protocol.value() != "groth16" {
            return Err(syn::Error::new(
                protocol.span(),
                format!(
                    "unsupported zk_verifier protocol \"{}\"; only \"groth16\" is supported",
                    protocol.value()
                ),
            ));
        }
        let vk = vk.ok_or_else(|| {
            syn::Error::new(
                Span::call_site(),
                "zk_verifier requires `vk = <const Groth16VerifyingKey>`",
            )
        })?;
        Ok(Self {
            vk,
            anti_replay,
            method,
        })
    }
}

fn lit_str(expr: &Expr, name: &str) -> syn::Result<LitStr> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(s), ..
        }) => Ok(s.clone()),
        other => Err(syn::Error::new_spanned(
            other,
            format!("`{name}` must be a string literal"),
        )),
    }
}

/// Generates typed Soroban verification entry points for a contract.
///
/// # Input format
///
/// Apply it to an inherent `impl` block of a `#[contract]` type **instead of**
/// `#[contractimpl]`. Any methods already written in the block are kept.
///
/// The attribute takes a comma-separated list of `key = value` arguments:
///
/// * `protocol = "groth16"` – **required**. The proof system. Only `"groth16"`
///   is supported.
/// * `vk = <expr>` – **required**. An expression of type
///   `Groth16VerifyingKey<'static>`, typically a `const` built by
///   [`include_snarkjs_vk!`] or [`snarkjs_vk!`].
/// * `anti_replay = true | false` – optional, default `false`. When `true`,
///   record a nullifier for every accepted proof and reject resubmissions with
///   `ZkContractError::ReplayDetected`.
/// * `method = "verify_proof"` – optional, default `"verify_proof"`. Name of
///   the generated verification entry point. Must be a valid Rust identifier.
///
/// # Expansion
///
/// The macro adds `#[::soroban_sdk::contractimpl]` to the `impl` block and
/// appends the generated methods:
///
/// ```text
/// #[::soroban_sdk::contractimpl]
/// impl MyVerifier {
///     // your existing items ...
///
///     pub fn <method>(
///         env: ::soroban_sdk::Env,
///         proof: ::soroban_sdk::BytesN<256>,
///         public_inputs: ::soroban_sdk::Vec<::soroban_sdk::U256>,
///     ) -> ::core::result::Result<bool, ::soroban_zk_std::ZkContractError> {
///         const __SOROBAN_ZK_VK: ::soroban_zk_std::Groth16VerifyingKey<'static> = <vk>;
///         ::soroban_zk_std::verifier::verify_groth16(
///             &env,
///             &__SOROBAN_ZK_VK,
///             &proof,
///             &public_inputs,
///             <anti_replay>,
///         )
///     }
///
///     // Only when anti_replay = true:
///     pub fn is_proof_spent(
///         env: ::soroban_sdk::Env,
///         proof: ::soroban_sdk::BytesN<256>,
///         public_inputs: ::soroban_sdk::Vec<::soroban_sdk::U256>,
///     ) -> bool {
///         ::soroban_zk_std::verifier::is_proof_spent(&env, &proof, &public_inputs)
///     }
/// }
/// ```
///
/// The generated verification method decodes `proof` as `A || B || C` (256
/// bytes, with G2 points in EIP-197 `c1 || c0` wire order), validates every
/// public input, runs the pairing check against the embedded key and publishes
/// a `ZkVerificationEvent` (see `EVENTS.md`) on success and on every failure
/// stage. It returns `Ok(false)` for a well-formed proof that does not verify,
/// and typed `ZkContractError` values for malformed inputs or replay.
///
/// # Compile-time errors
///
/// Each error is reported as a `compile_error!` at the offending attribute
/// argument (or `impl` item):
///
/// * `protocol` is missing, or is not the string `"groth16"`.
/// * `vk` is missing.
/// * An unknown argument name is used; only `protocol`, `vk`, `anti_replay`
///   and `method` are accepted.
/// * `protocol` or `method` is not a string literal, or `method` is not a valid
///   Rust identifier.
/// * `anti_replay` is not the boolean literal `true` or `false`.
/// * The attribute is applied to a trait `impl` block.
/// * The `impl` block already has a `#[contractimpl]` attribute (the macro
///   adds it itself).
///
/// Errors inside the `vk` expression (for example a broken
/// [`include_snarkjs_vk!`] path) are reported by that macro at its own span.
///
/// # Example
///
/// ```
/// # fn main() {}
/// use soroban_sdk::contract;
/// use soroban_zk_std::{include_snarkjs_vk, zk_verifier, Groth16VerifyingKey};
///
/// const MY_VK: Groth16VerifyingKey<'static> =
///     include_snarkjs_vk!("tests/fixtures/verification_key.json");
///
/// #[contract]
/// pub struct MyVerifier;
///
/// #[zk_verifier(protocol = "groth16", vk = MY_VK, anti_replay = true)]
/// impl MyVerifier {}
/// ```
///
/// This expands to a contract with `verify_proof` and `is_proof_spent` entry
/// points. The path to the verifying key is resolved relative to the manifest
/// directory of the crate that invokes the macro.
#[proc_macro_attribute]
pub fn zk_verifier(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as VerifierArgs);
    let mut item = parse_macro_input!(item as ItemImpl);

    if let Some((_, path, _)) = &item.trait_ {
        return syn::Error::new_spanned(
            path,
            "#[zk_verifier] must be applied to an inherent `impl` block, not a trait impl",
        )
        .to_compile_error()
        .into();
    }
    if let Some(attr) = item.attrs.iter().find(|a| {
        a.path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "contractimpl")
    }) {
        return syn::Error::new_spanned(
            attr,
            "#[zk_verifier] already applies #[contractimpl]; remove this attribute",
        )
        .to_compile_error()
        .into();
    }

    let VerifierArgs {
        vk,
        anti_replay,
        method,
    } = args;

    let verify_doc = format!(
        " Verifies a Groth16 proof (`A || B || C`, 256 bytes) against the embedded \
         verifying key and publishes a `ZkVerificationEvent`. Anti-replay: {anti_replay}."
    );
    let verify_fn: syn::ImplItem = syn::parse_quote! {
        #[doc = #verify_doc]
        pub fn #method(
            env: ::soroban_sdk::Env,
            proof: ::soroban_sdk::BytesN<256>,
            public_inputs: ::soroban_sdk::Vec<::soroban_sdk::U256>,
        ) -> ::core::result::Result<bool, ::soroban_zk_std::ZkContractError> {
            const __SOROBAN_ZK_VK: ::soroban_zk_std::Groth16VerifyingKey<'static> = #vk;
            ::soroban_zk_std::verifier::verify_groth16(
                &env,
                &__SOROBAN_ZK_VK,
                &proof,
                &public_inputs,
                #anti_replay,
            )
        }
    };
    item.items.push(verify_fn);

    if anti_replay {
        let spent_fn: syn::ImplItem = syn::parse_quote! {
            /// Returns `true` if this exact proof + public inputs were already
            /// accepted (anti-replay nullifier recorded).
            pub fn is_proof_spent(
                env: ::soroban_sdk::Env,
                proof: ::soroban_sdk::BytesN<256>,
                public_inputs: ::soroban_sdk::Vec<::soroban_sdk::U256>,
            ) -> bool {
                ::soroban_zk_std::verifier::is_proof_spent(&env, &proof, &public_inputs)
            }
        };
        item.items.push(spent_fn);
    }

    quote! {
        #[::soroban_sdk::contractimpl]
        #item
    }
    .into()
}
