Fixed

- On Android, subscription, geodata and external UI downloads verify TLS against the bundled WebPKI root certificates instead of the platform verifier, which needs a JVM that a standalone binary does not have. CA certificates installed on the device are not trusted for these downloads.
