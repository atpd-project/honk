Fixed

- Oversized Tailscale UDP datagrams are reported as a local size rejection rather than a transport failure, and a Tailscale identity that fails to load no longer leaves earlier instances running without an owner.
