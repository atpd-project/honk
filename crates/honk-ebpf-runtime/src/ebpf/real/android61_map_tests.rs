use super::*;
use aya::maps::{Array as AyaArray, IterableMap, MapData as AyaMapData, MapError};

#[test]
#[ignore = "requires root and an exact Linux 6.1 kernel"]
fn typed_routing_descriptor_preserves_committed_root_on_rejection() {
    let version = kernel_version().expect("read guest kernel version");
    assert_eq!((version.0, version.1), (6, 1), "exact Linux 6.1 fixture");

    let value = |generation| RoutingPolicyDescriptor {
        slot: generation as u32 & 1,
        features: 0x5a,
        generation,
        domain_map_id: 7,
        trace_policy: 11,
    };
    let mut first =
        routing::create_btf_routing_descriptor().expect("create first typed descriptor");
    first.set(0, &value(1), 0).expect("write first descriptor");
    let mut root = routing::create_test_routing_root(&first).expect("create typed routing root");
    root.set(0, &first, 0).expect("publish first descriptor");

    let mut second =
        routing::create_btf_routing_descriptor().expect("create second typed descriptor");
    second
        .set(0, &value(2), 0)
        .expect("write second descriptor");
    root.set(0, &second, 0).expect("publish fenced descriptor");
    let committed_id = root
        .get(&0, 0)
        .expect("read committed descriptor")
        .map()
        .info()
        .expect("read committed descriptor info")
        .id();

    let mut untyped: AyaArray<AyaMapData, RoutingPolicyDescriptor> =
        AyaArray::create(1, 0).expect("create old untyped descriptor");
    untyped
        .set(0, &value(3), 0)
        .expect("write old untyped descriptor");
    let error = root
        .set(0, &untyped, 0)
        .expect_err("Linux 6.1 must reject the BTF-incompatible descriptor");
    let errno = match &error {
        MapError::SyscallError(error) => error.io_error.raw_os_error(),
        _ => None,
    };
    assert_eq!(
        errno,
        Some(libc::EINVAL),
        "unexpected map-in-map rejection: {error}"
    );
    assert_eq!(
        root.get(&0, 0)
            .expect("read descriptor after rejection")
            .map()
            .info()
            .expect("read retained descriptor info")
            .id(),
        committed_id,
        "failed publication replaced the committed descriptor"
    );
}
