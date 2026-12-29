# bigip-archive-rs

Read BIG-IP UCS and gzip-tar QKView archives, including passphrase-encrypted UCS files.

| Crate | Responsibility |
| --- | --- |
| [`bigip-archive`](crates/bigip-archive) | Read and inventory archive bytes, select members, and extract SCF text |
| [`bigip-archive-input`](crates/bigip-archive-input) | Read files and stdin, resolve passphrases, and return source text with its origin |

`bigip_archive::open` opens every format: a saved configuration file (SCF), a UCS, an encrypted UCS and a QKView. It refuses a file over 2 GiB, and an archive that expands to more than 512 MiB and more than 32 times its size. It gives a `ConfigSet`: the digest of the source, and each file with its scope. The scopes are definitions, base, partition, user, scripts, certificate, key, variables (`BigDB.dat`) and the defaults of the variables. A key file gives only its size and digest.

Use the byte reader directly in native and browser applications. Supply a passphrase callback when opening encrypted UCS archives. The tests use shared plain and encrypted archives in `fixtures/`.

```sh
cargo test --locked --workspace
```
