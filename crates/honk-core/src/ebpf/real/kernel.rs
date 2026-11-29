const fn platform_floor(is_android: bool) -> (u32, u32, u32) {
    if is_android { (6, 6, 0) } else { (6, 12, 0) }
}

const MINIMUM_KERNEL: (u32, u32, u32) = platform_floor(cfg!(target_os = "android"));

#[cfg(target_os = "android")]
const _: () = assert!(
    MINIMUM_KERNEL.0 == 6 && MINIMUM_KERNEL.1 == 6 && MINIMUM_KERNEL.2 == 0,
    "Android kernel floor must be 6.6"
);
#[cfg(not(target_os = "android"))]
const _: () = assert!(
    MINIMUM_KERNEL.0 == 6 && MINIMUM_KERNEL.1 == 12 && MINIMUM_KERNEL.2 == 0,
    "Linux kernel floor must be 6.12"
);

pub(super) fn require_supported() -> anyhow::Result<()> {
    let version = super::kernel_version()
        .ok_or_else(|| anyhow::anyhow!("cannot determine kernel version"))?;
    #[cfg(not(test))]
    let floor = MINIMUM_KERNEL;
    #[cfg(test)]
    let floor = test_floor(
        MINIMUM_KERNEL,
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
fn test_floor(
    fallback: (u32, u32, u32),
    lane: Option<&str>,
    expected: Option<&str>,
    actual: Option<&str>,
) -> (u32, u32, u32) {
    if lane == Some("android66-full")
        && expected == Some("6.6.0-060600-generic")
        && actual.map(str::trim) == expected
    {
        (6, 6, 0)
    } else {
        fallback
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_floor_requires_the_exact_android66_guest() {
        let release = "6.6.0-060600-generic";
        let guest_floor = test_floor(
            platform_floor(false),
            Some("android66-full"),
            Some(release),
            Some("6.6.0-060600-generic\n"),
        );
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
            for android in [false, true] {
                let fallback = platform_floor(android);
                let floor = test_floor(fallback, lane, expected, actual);
                assert_eq!(
                    floor, fallback,
                    "{android}/{lane:?}/{expected:?}/{actual:?}"
                );
                assert!(require_version((6, 5, 255), floor).is_err());
                assert_eq!(require_version((6, 6, 0), floor).is_ok(), android);
                assert_eq!(require_version((6, 11, 255), floor).is_ok(), android);
                assert!(require_version((6, 12, 0), floor).is_ok());
            }
        }
    }

    #[test]
    fn android_floor_accepts_66_and_rejects_65() {
        let floor = platform_floor(true);
        assert!(require_version((6, 5, 255), floor).is_err());
        assert!(
            require_version((6, 6, 0), floor).is_ok(),
            "Android must admit 6.6.0"
        );
        assert_eq!(floor, (6, 6, 0));
        for version in [(6, 6, 118), (6, 11, 255), (6, 12, 0), (7, 0, 0)] {
            assert!(require_version(version, floor).is_ok(), "{version:?}");
        }
    }

    #[test]
    fn linux_floor_keeps_its_inclusive_612_boundary() {
        let floor = platform_floor(false);
        assert_eq!(floor, (6, 12, 0));
        for version in [(6, 5, 255), (6, 6, 0), (6, 6, 118), (6, 11, 255)] {
            assert!(require_version(version, floor).is_err(), "{version:?}");
        }
        assert!(require_version((6, 12, 0), floor).is_ok());
        assert!(require_version((6, 12, 107), floor).is_ok());
        assert!(require_version((7, 0, 0), floor).is_ok());
    }

    #[test]
    fn production_floor_matches_the_target() {
        #[cfg(target_os = "android")]
        assert_eq!(MINIMUM_KERNEL, (6, 6, 0));
        #[cfg(not(target_os = "android"))]
        assert_eq!(MINIMUM_KERNEL, (6, 12, 0));
    }
}
