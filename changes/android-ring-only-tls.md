Internal

- Production and test builds use only the ring rustls provider; `aws-lc-rs` and `aws-lc-sys` are no longer built, including for the test-only reqwest HTTP client.
