use super::*;

/// Startup hands the preallocated LRU maps created before the load to
/// the loader. They carry no BTF, unlike the maps aya creates from the object.
#[tokio::test]
#[ignore = "requires root; run via just test-netns"]
async fn startup_adopts_early_lru_maps() {
    let pin_root =
        Path::new("/sys/fs/bpf").join(format!("honk-early-maps-test-{}", std::process::id()));
    let (_dae0, mut backend) = load_bare(&pin_root).await;
    {
        let bpf = backend.bpf().unwrap();
        let maps = backend.maps().unwrap();
        let btf_id = |name: &str| {
            // Startup moves most maps out of the object into the backend.
            let map = maps
                .get(name)
                .or_else(|| bpf.map(name))
                .unwrap_or_else(|| panic!("{name} not loaded"));
            syscall::raw_map_info(syscall::map_raw_fd(map))
                .unwrap_or_else(|error| panic!("{name} info: {error}"))
                .btf_id
        };
        assert_ne!(
            btf_id("CLIENT_REPLY_TRACK"),
            0,
            "aya-created maps carry BTF"
        );
        for name in ["NEW_FLOW_RATE", "FLOW_EXPIRY_HINT", "ROUTE_TRACE_MAP"] {
            assert_eq!(btf_id(name), 0, "{name} was created by the loader");
        }
    }
    backend.detach_hooks().expect("detach hooks");
    backend.cleanup().await.expect("cleanup");
    for name in [
        UDP_DECISION_SEQUENCE_MAP,
        routing::ROUTING_GENERATION_SEQUENCE_MAP,
    ] {
        std::fs::remove_file(pin_root.join(name)).expect("remove test allocator pin");
    }
    std::fs::remove_dir(&pin_root).expect("remove test pin root");
}
