//! Operator configuration loading and admission helpers shared across startup
//! and the native configuration API.

use honk_config::Config;
use honk_config::diagnostic::{
    DetailedDiagnostic, DiagnosticSources, SettingPath, SourceRef, finish_attempt,
};
use honk_config::error::{DetailedConfigError, ErrorCategory};

#[cfg(feature = "native-api")]
use super::SourceUpdate;
use crate::subscription;

pub(crate) fn load_operator_config(
    path: &str,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<Config, DetailedConfigError> {
    let start = diagnostics.len();
    // The file loader already owns parse failures; only validation finishes here.
    let config = Config::from_file_with_detailed_diagnostics(path, diagnostics)?;
    let source = diagnostics.get(start).map_or_else(
        || DiagnosticSources::new(Some(path.into())).root(),
        |diagnostic| diagnostic.source.sources().root(),
    );
    admit_operator_config(config, source, diagnostics)
}

pub(crate) fn admit_operator_config(
    config: Config,
    source: SourceRef,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<Config, DetailedConfigError> {
    config.append_diagnostics(source.clone(), diagnostics);
    let result = config.validate_detailed().and_then(|()| {
        subscription::validate_subscription_ids(&config.subscriptions).map_err(|_| {
            DetailedConfigError::new(
                ErrorCategory::Validation,
                "invalid-subscription-id",
                source.clone(),
                SettingPath::new("subscriptions").field("id"),
                "subscription IDs must be non-nil and unique",
            )
        })
    });
    let result = result.map_err(|mut error| {
        error.diagnostic.source = source;
        error
    });
    finish_attempt(result.map(|()| config), diagnostics)
}

#[cfg(feature = "native-api")]
pub(crate) fn load_operator_config_captured(
    path: &std::path::Path,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<(Config, Option<SourceUpdate>), DetailedConfigError> {
    if !path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
    {
        return load_operator_config(path.to_str().unwrap_or(""), diagnostics)
            .map(|config| (config, None));
    }
    let start = diagnostics.len();
    let loaded = match Config::from_json_file_with_sources(
        path,
        &std::collections::HashMap::new(),
        honk_config::sources::SourceLimits::default(),
        diagnostics,
    ) {
        Ok(loaded) => loaded,
        Err(captured_error) => {
            diagnostics.truncate(start);
            let config = load_operator_config(path.to_str().unwrap_or(""), diagnostics)?;
            if config.experimental.native_api.config_write {
                return Err(captured_error);
            }
            return Ok((config, None));
        }
    };
    let source = loaded.sources[0].source.clone();
    let config = admit_operator_config(loaded.config, source, diagnostics)?;
    Ok((
        config,
        Some(SourceUpdate {
            sources: loaded.sources,
            dependencies: Vec::new(),
            geo_sources: None,
        }),
    ))
}
