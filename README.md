# Cryptography Engineering

Original study companion to Niels Ferguson, Bruce Schneier, and Tadayoshi Kohno's *Cryptography Engineering: Design Principles and Practical Applications* (Wiley, 2010; ISBN 9780470474242). It follows all 23 chapters and 331 numbered entries in the [publisher's contents](https://catalogimages.wiley.com/images/db/pdf/9780470474242.toc.pdf). Section IDs match the print edition; the headings and notes are in our own words. See [the author's book page](https://www.schneier.com/books/cryptography-engineering/) for errata and teaching resources.

Start with the [reading map](chapters/guide.md), browse the [chapter files](chapters/), or open the searchable reader locally. From the repo root:

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

Open <http://127.0.0.1:8000/>. The reader requires JavaScript and fetches pinned Markdown, sanitizer, and highlighting assets from jsDelivr and cdnjs. No GitHub Pages deployment is assumed. The Markdown files can also be read offline in an editor.

## Run the paired labs

```sh
python3 examples/python/labs.py
cargo test --locked --manifest-path examples/rust/Cargo.toml
```

Both implementations cover the same HMAC and HKDF fixtures, including public known-answer and negative verification checks. Python uses the standard library; Rust uses the lockfile-pinned RustCrypto dependencies (Cargo needs registry access on first use). The [lab guide](chapters/labs.md) explains the tests and their limits. The labs are examples, not protocols or production key-management code.

The book dates to 2010. Historical primitives and constructions are context, not deployment recommendations. For deployed systems, use a maintained, reviewed protocol and library under your organization's policy. No book text, PDF, or publisher exercises are redistributed; this repo's license covers only the original contributions.
