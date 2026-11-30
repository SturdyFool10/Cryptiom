# No panics, and errors that say what happened

**Policy (owner decision).** Nothing in this repository may stop itself with a panic. A program may stop only when it
cannot go on at all: it is out of memory, or it must write to storage and the storage is full. Everything else returns
an error that says exactly what happened, in words that the person (for an app) or the operator (for a server) can
act on.

## How it is enforced

The workspace `Cargo.toml` denies these Clippy lints for every crate, and `cargo clippy --workspace --all-targets -- -D warnings`
must stay clean:

`unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `unreachable`, `indexing_slicing`, `string_slice`.

Tests are exempt (`clippy.toml`): a failing assertion is how a test reports. So are the explicitly marked test-support
modules (the storage conformance suite, the software passkey authenticator), which are only ever called from tests.

## What replaced each kind of panic

| Was | Now |
|---|---|
| `lock().unwrap()` on a mutex or rwlock | `lock_or_recover()` / `read_or_recover()` / `write_or_recover()` (`cryptiom_core`): a lock whose holder died is still opened |
| `slice[..n]`, `bytes[i]`, `&text[a..b]` | `get`, `split_first_chunk`, `split_at_checked`, `chunks_exact`; or an error naming what was too short |
| `try_into().expect("16")` | `cryptiom_core::prefix`, `suffix`, `array_of`, or an error |
| `cbor::encode(..).expect("distinct keys")` | `cbor::to_bytes`, which cannot fail for values the program built itself (`cbor::encode` still validates outside input) |
| hand-rolled hex parsing | `cryptiom_core::hex` |
| `HMAC` constructor `.expect` | HMAC-SHA256 written out in `kdf::hmac_sha256`, so there is nothing to fail |
| `unreachable!()` after a check | the branch returns an error that says what was wrong |
| a thread or task that "cannot fail" | the failure is returned (`spawn`, `blocking`) or reported with its cause |
| unbounded sizes taken from a peer | checked first (`n > MAX.saturating_sub(already)`), never added |

## Where errors go

* **Servers:** the cause goes to the log (`tracing`) and, for a bad request, back to the caller with the reason. Startup
  problems are returned to `main` with context and printed, for example which file, key or address is wrong and what to
  change.
* **The app:** every `ClientError` reaches the person as a sentence (`user_message`), for example a damaged invite link says
  which part is damaged.
* **If something still panics** (a bug in a dependency), the panic hook (`install_panic_report`, and the app's logging)
  prints the message and place to the log and to stderr with a request to report it. It is never silent.

## What this does not cover

* Integer arithmetic. In a release build `+` and `-` wrap rather than panic, and counters are `u64`. The places where a
  peer controls a number that is added or subtracted (chunk sizes, counters, timestamps) are checked or saturating.
  `arithmetic_side_effects` is not enabled: it flags about two hundred sites that are counters or fixed-size indexes.
* Running out of memory or disk. These stop the process on purpose; the operating system or the SQLite error says why.
