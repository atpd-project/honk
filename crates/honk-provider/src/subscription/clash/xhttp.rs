//! Mihomo `xhttp-opts`, including the Xray-shaped `download-settings` panels emit.

use honk_config::node::{XhttpDownload, XhttpOptions, XhttpRange, XhttpXmux, XrayDownload};
use serde_yaml::{Mapping, Value};

pub(super) fn options(value: &Value) -> Result<XhttpOptions, &'static str> {
    let mut options = value
        .as_mapping()
        .ok_or("xhttp-opts must be a mapping")?
        .clone();
    // `download` is the canonical field, not a mihomo key.
    if options.contains_key("download") {
        return Err("invalid XHTTP options");
    }
    drop_server_claims(&mut options)?;
    let primary_xmux = options
        .remove("xmux")
        .map(serde_yaml::from_value::<XhttpXmux>)
        .transpose()
        .map_err(|_| "invalid XHTTP options")?;
    let fallback_xmux = options
        .remove("reuse-settings")
        .map(serde_yaml::from_value::<XhttpXmux>)
        .transpose()
        .map_err(|_| "invalid XHTTP options")?;
    let xmux = primary_xmux
        .or(fallback_xmux)
        .and_then(XhttpXmux::canonical);
    let download = options
        .remove("download-settings")
        .map(download_settings)
        .transpose()?;
    let mut xhttp: XhttpOptions =
        serde_yaml::from_value(Value::Mapping(options)).map_err(|_| "invalid XHTTP options")?;
    xhttp.xmux = xmux;
    xhttp.download = download.map(Box::new);
    Ok(xhttp)
}

fn drop_checked<T: serde::de::DeserializeOwned>(
    options: &mut Mapping,
    key: &str,
) -> Result<(), &'static str> {
    match options.remove(key) {
        Some(value) => serde_yaml::from_value::<T>(value)
            .map(drop)
            .map_err(|_| "invalid XHTTP options"),
        None => Ok(()),
    }
}

/// Server-only options leave a client's requests unchanged.
fn drop_server_claims(options: &mut Mapping) -> Result<(), &'static str> {
    drop_checked::<bool>(options, "no-sse-header")?;
    drop_checked::<u64>(options, "sc-max-buffered-posts")?;
    drop_checked::<XhttpRange>(options, "sc-stream-up-server-secs")
}

/// Panels emit an Xray StreamConfig plus flat mihomo-style keys here.
fn download_settings(value: Value) -> Result<XhttpDownload, &'static str> {
    let invalid = "invalid XHTTP download-settings";
    let Value::Mapping(mut flat) = value else {
        return Err(invalid);
    };
    let mut xray = Mapping::new();
    for key in [
        "address",
        "port",
        "network",
        "security",
        "alpn",
        "tlsSettings",
        "realitySettings",
        "xhttpSettings",
    ] {
        if let Some(value) = flat.remove(key) {
            xray.insert(key.into(), value);
        }
    }
    let padding = flat
        .remove("x-padding-bytes")
        .map(serde_yaml::from_value::<XhttpRange>)
        .transpose()
        .map_err(|_| invalid)?;
    // Upload-only request options: a GET sends none of them.
    drop_checked::<bool>(&mut flat, "no-grpc-header")?;
    drop_checked::<XhttpRange>(&mut flat, "sc-max-each-post-bytes")?;
    drop_checked::<XhttpRange>(&mut flat, "sc-min-posts-interval-ms")?;
    drop_server_claims(&mut flat)?;
    drop_checked::<XhttpXmux>(&mut flat, "xmux")?;
    drop_checked::<XhttpXmux>(&mut flat, "reuse-settings")?;
    if !flat.is_empty() {
        return Err(invalid);
    }
    let mut download = serde_yaml::from_value::<XrayDownload>(Value::Mapping(xray))
        .map_err(|_| invalid)?
        .into_download()?;
    if let Some(padding) = padding {
        download.x_padding_bytes = padding;
    }
    Ok(download)
}
