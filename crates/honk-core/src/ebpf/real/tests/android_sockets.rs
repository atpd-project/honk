use super::*;
use crate::ebpf::interface::TcProgram;
use honk_outbound::util::SocketRegistrar as _;
use std::time::Duration;

#[test]
#[ignore = "requires disposable VM, root, TCX and an eBPF object"]
fn owned_sockets_bypass_before_tuple_publication_without_identity_hooks() {
    kernel::require_supported().unwrap();
    let expected = std::env::var("HONK_CI_EXPECTED_KERNEL").unwrap();
    assert_eq!(
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap()
            .trim(),
        expected
    );
    assert!(std::env::var_os("HONK_CI_VM_LANE").is_some());
    private_netns(|| {
        let mut netlink = crate::netlink::NlSock::new().unwrap();
        let (lo, _) = netlink.get_link("lo").unwrap();
        netlink.set_link_up(lo, true).unwrap();
        let param = DaeParam {
            control_plane_pid: std::process::id(),
            dae_socket_mark: DAE_BYPASS_MARK,
            ..Default::default()
        };
        let mut backend = RealEbpfBackend::load_routing_test_fixture_profile(
            crate::DEFAULT_BPF_OBJECT,
            param,
            &[TcProgram::WanEgressL2],
            true,
        )
        .unwrap();
        assert!(backend.cgroup_sock_links.is_empty());
        assert!(backend.cgroup_sock_addr_links.is_empty());
        assert!(backend.tcp_proof_link.is_none());
        let registrar = socket_registration::OwnedSocketRegistrar::from_map(
            backend.maps().unwrap().get("SOCKET_IDENTITY").unwrap(),
        )
        .unwrap();
        let tcp = std::net::TcpListener::bind("127.0.0.2:0").unwrap();
        tcp.set_nonblocking(true).unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.2:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        backend.set_datapath_ready(true).unwrap();
        let program: &mut aya::programs::SchedClassifier = backend
            .startup_object_mut()
            .unwrap()
            .program_mut("wan_egress_l2")
            .unwrap()
            .try_into()
            .unwrap();
        let id = program
            .attach(
                c"lo",
                aya::programs::tc::TcAttach::Tcx {
                    attach_type: aya::programs::TcAttachType::Egress,
                    order: Default::default(),
                },
            )
            .unwrap();
        let _link = program.take_link(id).unwrap();
        let mut received = [0u8; 8];
        let sender =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        assert_eq!(sender.mark().unwrap(), 0);
        registrar.register(sender.as_fd()).unwrap();
        sender
            .send_to(b"owned", &udp.local_addr().unwrap().into())
            .unwrap();
        let (length, _) = udp.recv_from(&mut received).unwrap();
        assert_eq!(&received[..length], b"owned");
        let client =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        assert_eq!(client.mark().unwrap(), 0);
        registrar.register(client.as_fd()).unwrap();
        client
            .connect_timeout(&tcp.local_addr().unwrap().into(), Duration::from_secs(1))
            .unwrap();
        let (_accepted, _) = tcp.accept().unwrap();
        assert_unpublished(&backend);

        // A downstream SHOT distinguishes terminating PASS from TCX NEXT.
        let sentinel = append_drop_sentinel(lo);
        sender
            .send_to(b"final", &udp.local_addr().unwrap().into())
            .unwrap();
        let (length, _) = udp.recv_from(&mut received).unwrap();
        assert_eq!(&received[..length], b"final");
        drop(sentinel);

        // No descriptor is installed: reaching policy must drop, not bypass.
        let missing =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        missing
            .send_to(b"missing", &udp.local_addr().unwrap().into())
            .unwrap();
        assert!(udp.recv_from(&mut received).is_err());
        let foreign =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        let mut storage = aya::maps::SkStorage::<_, SocketIdentity>::try_from(
            backend
                .maps_mut()
                .unwrap()
                .get_mut("SOCKET_IDENTITY")
                .unwrap(),
        )
        .unwrap();
        storage
            .insert(
                &foreign,
                &SocketIdentity {
                    pid: std::process::id().checked_add(1).unwrap(),
                    pname: [0; 16],
                },
                0,
            )
            .unwrap();
        drop(storage);
        foreign
            .send_to(b"foreign", &udp.local_addr().unwrap().into())
            .unwrap();
        assert!(udp.recv_from(&mut received).is_err());
        sender.set_mark(NFQUEUE_PENDING_MARK | 1).unwrap();
        sender
            .send_to(b"pending", &udp.local_addr().unwrap().into())
            .unwrap();
        assert!(udp.recv_from(&mut received).is_err());
        let pending_tcp =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        registrar.register(pending_tcp.as_fd()).unwrap();
        pending_tcp.set_mark(NFQUEUE_PENDING_MARK | 1).unwrap();
        assert!(
            pending_tcp
                .connect_timeout(
                    &tcp.local_addr().unwrap().into(),
                    Duration::from_millis(200)
                )
                .is_err()
        );
        assert!(tcp.accept().is_err());
        assert_unpublished(&backend);
    });
}

fn append_drop_sentinel(ifindex: u32) -> std::os::fd::OwnedFd {
    use aya_obj::generated::{BPF_F_AFTER, bpf_attach_type, bpf_attr, bpf_cmd, bpf_prog_type};
    use std::os::fd::FromRawFd as _;
    let program = raw_bpf::load_program(
        bpf_prog_type::BPF_PROG_TYPE_SCHED_CLS,
        &[
            raw_bpf::insn(raw_bpf::MOV64_IMM, 0, 0, 0, 2),
            raw_bpf::insn(raw_bpf::EXIT, 0, 0, 0, 0),
        ],
    )
    .unwrap();
    let mut create: bpf_attr = unsafe { core::mem::zeroed() };
    create.link_create.__bindgen_anon_1.prog_fd = program.as_raw_fd() as u32;
    create.link_create.__bindgen_anon_2.target_ifindex = ifindex;
    create.link_create.attach_type = bpf_attach_type::BPF_TCX_EGRESS as u32;
    create.link_create.flags = BPF_F_AFTER;
    let link = unsafe { syscall::bpf_syscall(bpf_cmd::BPF_LINK_CREATE as _, &mut create) }.unwrap();
    unsafe { std::os::fd::OwnedFd::from_raw_fd(link as i32) }
}

fn assert_unpublished(backend: &RealEbpfBackend) {
    let maps = backend.maps().unwrap();
    for name in [
        "TCP_PUBLISHING",
        "ROUTING_HANDOFF_MAP",
        "REDIRECT_TRACK",
        "CONN_STATE_MAP",
    ] {
        let map = maps.get(name).unwrap();
        let raw = syscall::map_data(map);
        assert!(
            syscall::next_flow_key(raw.fd().as_fd().as_raw_fd(), None)
                .unwrap()
                .is_none(),
            "{name}"
        );
    }
    let sequence =
        aya::maps::Array::<_, honk_ebpf_common::conn::FlowIncarnationSequence>::try_from(
            maps.get("FLOW_INCARNATION_SEQUENCE").unwrap(),
        )
        .unwrap()
        .get(&0, 0)
        .unwrap();
    assert_eq!(
        sequence.next, 0,
        "bypass must precede TCP incarnation allocation"
    );
}
