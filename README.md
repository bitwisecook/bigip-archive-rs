# bigip-archive-rs

Read BIG-IP UCS and gzip-tar QKView archives, including passphrase-encrypted UCS files.

| Crate | Responsibility |
| --- | --- |
| [`bigip-archive`](crates/bigip-archive) | Read and inventory archive bytes, select members, and extract SCF text |
| [`bigip-archive-input`](crates/bigip-archive-input) | Read files and stdin, resolve passphrases, and return source text with its origin |

Use the byte reader directly in native and browser applications. Supply a passphrase callback when opening encrypted UCS archives. The tests use shared plain and encrypted archives in `fixtures/`.

```sh
cargo test --locked --workspace
```
