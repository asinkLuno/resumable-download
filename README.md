# resumable-download

Resumable, sha256-verified HTTP file downloads for async Rust. One function,
no cancellation token, no TLS opinions.

```rust
use resumable_download::{download, Expected};

let expected = Expected {
    size: 1_133_080_448,
    sha256: "dc5f44fcf1fa496ee7ad725982c0c8c553a4de00259b53af84c4b89fb0c06699".into(),
};
download(&client, url, &dest, &expected, |done| {
    println!("{done}/{}", expected.size);
})
.await?;
```

## How it works

- Bytes are written to `<dest>.part` as they arrive. `dest` only appears after
  the whole file has been received and its sha256 matches, so a file at `dest`
  is always a verified file.
- A later call continues from the length of the `.part` file with a
  `Range` request. If the server answers `200` instead of `206` it ignored the
  range, and the part file is started over.
- Cancelling is dropping the future: every chunk is flushed to disk before the
  next one is requested, so an aborted task leaves a `.part` file that holds
  exactly the bytes reported so far. Use `tokio::select!`, `AbortHandle`, or
  whatever your runtime offers.
- The digest is computed while the download runs. On resume the existing prefix
  is hashed once before the request is sent, so the file is read sequentially
  exactly once in total.
- Progress is reported at the start, at most once every 512 KiB, and at the
  end.

## What the caller decides

The caller passes its own `reqwest::Client`, so the TLS backend, proxies and
timeouts are the application's choice. The crate's only reqwest dependency is
the request/response API.

Bytes past `expected.size` are never written. A body shorter than expected is
an [`Error::Size`], a mismatching digest is an [`Error::Sha256`]; both remove
the part file so the next attempt starts clean.

## Tests

`cargo test` spins up a local HTTP server per test that honours or ignores
`Range`, so every path (fresh, resumed, restarted, corrupt, short) runs over
real sockets.
