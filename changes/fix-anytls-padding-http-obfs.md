Fixed

- Accept CRLF lines, whitespace around separators, and `stop=-1` in AnyTLS padding schemes while rejecting invalid or overflowing `stop` counts.
- Avoid premature EOF and preserve inline body bytes on HTTP `simple-obfs` responses whose headers arrive separately or on zero-capacity reads.
