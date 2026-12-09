# Paired Python and Rust labs

These standalone checks use public fixtures only, on local data. Use established protocol libraries for deployment. Neither lab models a live channel, identity validation, persistent storage, or entropy collection.

- [Python tests](../examples/python/labs.py)
- [Rust tests and library](../examples/rust/src/lib.rs)

## Lab A: Verify a message authenticator

**Read with [Chapter 6](06.md).** Both languages verify [RFC 4231 case 1](https://www.rfc-editor.org/rfc/rfc4231#section-4.2). A known answer catches shared encoder or algorithm mistakes that a round trip can conceal. The same check must reject a different message, a shortened tag, and an incorrect verification key. Python uses the [standard-library HMAC API](https://docs.python.org/3/library/hmac.html) including `compare_digest`; Rust uses [RustCrypto HMAC](https://github.com/RustCrypto/MACs/tree/master/hmac) verification. Exact input bytes are authoritative. A successful check still does not by itself say when a message was sent or whether a business operation is authorized.

**Self-check.** A stored reading passes verification twice. Is that an HMAC failure? No. MAC correctness is independent of application freshness. Duplicate accounting needs its own receiver policy and durable state.

## Lab B: Give derived keys distinct roles

**Read with [Chapter 14](14.md).** Both languages check [RFC 5869 A.1 and A.3](https://www.rfc-editor.org/rfc/rfc5869#appendix-A), including salt and context handling. Python spells out the RFC's extract/expand sequence using library HMAC for teaching; Rust delegates both steps to [RustCrypto HKDF](https://github.com/RustCrypto/KDFs/tree/master/hkdf). The tests check deterministic derivation, different role labels, exact output lengths across block boundaries, and rejection above the RFC limit. Distinct sample outputs illustrate domain separation; they do not prove it for all inputs.

**Self-check.** Why label frame authentication differently from archive authentication? They have different uses and often different retention periods. A shared initial secret does not justify reusing the same derived key across them. HKDF is not a password-hardening algorithm and cannot make a truly low-entropy input strong.

## Run both test suites

```sh
python3 examples/python/labs.py
cargo test --locked --manifest-path examples/rust/Cargo.toml
```
