use super::*;

impl CapturedConfig {
    pub(crate) fn validate(self) -> Result<ValidatedConfig, DetailedConfigError> {
        let Self {
            config,
            sources,
            dependencies,
            hosts,
            ech_paths,
            dependency_root,
        } = self;
        let source = &sources[0].source;
        let hosts = hosts
            .parse()
            .map_err(|cause| dependency_error(source, "dns", cause))?;
        let mut shared = honk_core::routing::SharedMatchers::default();
        let router = Router::from_config_sharing(
            &config.routing,
            &config.experimental.clash_api.effective_modes(),
            &mut shared,
        )
        .map_err(|_| {
            error(
                source,
                "routing",
                "invalid-routing-config",
                "routing configuration cannot be compiled",
            )
        })?;
        ControlPlane::compile_routing_plan(&config, &router).map_err(|_| {
            error(
                source,
                "routing",
                "invalid-routing-config",
                "routing configuration cannot be compiled",
            )
        })?;
        DnsRouter::new_sharing(
            &config.dns,
            &config.experimental.clash_api.effective_modes(),
            &mut shared,
        )
        .map_err(|_| {
            error(
                source,
                "dns",
                "invalid-dns-config",
                "DNS routing configuration cannot be compiled",
            )
        })?;
        PolicyId::from_config_with_artifacts(&config.dns, &hosts.fingerprint()).map_err(|_| {
            error(
                source,
                "dns",
                "invalid-dns-config",
                "DNS policy configuration is invalid",
            )
        })?;
        Ok(ValidatedConfig {
            config,
            sources,
            dependencies,
            ech_paths,
            dependency_root,
        })
    }
}

impl ValidatedConfig {
    pub(crate) fn recapture_dependencies(
        &self,
        active: &Config,
        data_dir: &Path,
        limits: SourceLimits,
        deferred: &[honk_config::subscription::Subscription],
    ) -> io::Result<Vec<DependencySnapshot>> {
        let mut capture = Capture::new(
            &self.sources,
            self.dependency_root.as_deref(),
            active,
            data_dir,
            limits,
            &[],
        )?;
        if self
            .config
            .subscriptions
            .iter()
            .any(|subscription| subscription.enabled)
        {
            let store = StoredBodies::open(data_dir)?;
            for (index, subscription) in self
                .config
                .subscriptions
                .iter()
                .enumerate()
                .filter(|(_, subscription)| subscription.enabled)
            {
                if deferred.iter().any(|owner| {
                    honk_core::subscription::same_subscription_source_spec(owner, subscription)
                }) {
                    continue;
                }
                if let Some(body) = store
                    .as_ref()
                    .map(|store| store.find(subscription))
                    .transpose()?
                    .flatten()
                {
                    let (label, length) = (body.label.clone(), body.length);
                    capture.stored(label, length, DependencyReader::Subscription(index), || {
                        body.read()
                    })?;
                }
            }
        }
        for (index, path) in self.config.dns.hosts.iter().enumerate() {
            capture.text(path, DependencyReader::Hosts(index, path.clone()))?;
        }
        for (index, path) in self.ech_paths.iter().enumerate() {
            capture.text(path, DependencyReader::Ech(index, path.clone()))?;
        }
        let mut dependencies: Vec<_> = capture
            .files
            .into_iter()
            .map(|(snapshot, _)| snapshot)
            .collect();
        dependencies.sort_unstable();
        Ok(dependencies)
    }
}
