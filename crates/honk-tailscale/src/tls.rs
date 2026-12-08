//! TLS trust shared by the control and DERP connections.

use std::sync::LazyLock;

use boring::error::ErrorStack;
use boring::ssl::{SslConnector, SslConnectorBuilder, SslMethod};
use boring::x509::X509;
use boring::x509::store::{X509Store, X509StoreBuilder};

/// Mozilla roots, parsed once. Every live connection keeps its context's
/// store, so a per-dial store would keep one parsed copy per connection.
fn root_store() -> Result<X509Store, ErrorStack> {
    static ROOTS: LazyLock<Option<X509Store>> = LazyLock::new(|| build_store(&[]).ok());
    match &*ROOTS {
        Some(store) => Ok(store.clone()),
        None => build_store(&[]),
    }
}

fn build_store(extra_roots: &[Vec<u8>]) -> Result<X509Store, ErrorStack> {
    let mut builder = X509StoreBuilder::new()?;
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        if let Ok(cert) = X509::from_der(der.as_ref()) {
            builder.add_cert(cert)?;
        }
    }
    for der in extra_roots {
        builder.add_cert(X509::from_der(der)?)?;
    }
    Ok(builder.build())
}

/// A connector trusting the Mozilla roots plus `extra_roots` (DER).
///
/// Replacing the store, rather than adding to `cert_store_mut`, also drops
/// the copy of the system bundle `SslConnector::builder` loads.
pub(crate) fn connector(extra_roots: &[Vec<u8>]) -> Result<SslConnectorBuilder, ErrorStack> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_cert_store(if extra_roots.is_empty() {
        root_store()?
    } else {
        build_store(extra_roots)?
    });
    Ok(builder)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connectors_share_one_parsed_root_store() {
        let first = connector(&[]).unwrap().build();
        let second = connector(&[]).unwrap().build();
        assert!(std::ptr::eq(
            first.context().cert_store(),
            second.context().cert_store()
        ));
    }
}
