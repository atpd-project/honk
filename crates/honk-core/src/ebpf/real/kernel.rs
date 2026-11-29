const MINIMUM_KERNEL: (u32, u32, u32) = (6, 12, 0);

pub(super) fn require_supported() -> anyhow::Result<()> {
    let version = super::kernel_version()
        .ok_or_else(|| anyhow::anyhow!("cannot determine kernel version"))?;
    #[cfg(not(test))]
    let floor = MINIMUM_KERNEL;
    #[cfg(test)]
    let floor = test_floor(
        std::env::var("HONK_CI_VM_LANE").ok().as_deref(),
        std::env::var("HONK_CI_EXPECTED_KERNEL").ok().as_deref(),
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .as_deref(),
    );
    require_version(version, floor)
}

fn require_version(version: (u32, u32, u32), floor: (u32, u32, u32)) -> anyhow::Result<()> {
    anyhow::ensure!(
        version >= floor,
        "compiled routing requires Linux {}.{} or newer (running {}.{}.{})",
        floor.0,
        floor.1,
        version.0,
        version.1,
        version.2
    );
    Ok(())
}

#[cfg(test)]
fn test_floor(lane: Option<&str>, expected: Option<&str>, actual: Option<&str>) -> (u32, u32, u32) {
    if lane == Some("android66-full")
        && expected == Some("6.6.0-060600-generic")
        && actual.map(str::trim) == expected
    {
        (6, 6, 0)
    } else {
        MINIMUM_KERNEL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_floor_requires_the_exact_android66_guest() {
        let release = "6.6.0-060600-generic";
        let guest_floor = test_floor(Some("android66-full"), Some(release), Some(release));
        assert!(require_version((6, 5, 255), guest_floor).is_err());
        assert!(require_version((6, 6, 0), guest_floor).is_ok());
        assert!(require_version((6, 11, 255), guest_floor).is_ok());
        assert!(require_version((6, 12, 0), guest_floor).is_ok());
        for (lane, expected, actual) in [
            (None, Some(release), Some(release)),
            (Some("floor"), Some(release), Some(release)),
            (Some("android66-full"), None, Some(release)),
            (Some("android66-full"), Some(""), Some("")),
            (Some("android66-full"), Some("6.6.118"), Some("6.6.118")),
            (Some("android66-full"), Some(release), None),
            (Some("android66-full"), Some(release), Some("6.6.0-other")),
        ] {
            let floor = test_floor(lane, expected, actual);
            assert!(
                require_version((6, 6, 0), floor).is_err(),
                "{lane:?}/{expected:?}/{actual:?}"
            );
            assert!(require_version((6, 11, 255), floor).is_err());
            assert!(require_version((6, 12, 0), floor).is_ok());
        }
    }

    #[test]
    fn production_floor_keeps_its_inclusive_612_boundary() {
        assert!(require_version((6, 5, 255), MINIMUM_KERNEL).is_err());
        assert!(require_version((6, 6, 0), MINIMUM_KERNEL).is_err());
        assert!(require_version((6, 11, 255), MINIMUM_KERNEL).is_err());
        assert!(require_version((6, 12, 0), MINIMUM_KERNEL).is_ok());
        assert!(require_version((7, 0, 0), MINIMUM_KERNEL).is_ok());
    }
}
