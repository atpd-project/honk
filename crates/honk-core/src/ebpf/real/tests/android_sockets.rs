use super::*;
use crate::ebpf::interface::TcProgram;
use honk_outbound::util::SocketRegistrar as _;
use std::time::Duration;

#[test]
#[ignore = "requires disposable VM, root, and an eBPF object"]
fn owned_sockets_bypass_before_tuple_publication_without_identity_hooks() {
    use crate::ebpf::interface::{ClsactBinding, Direction, OwnedLink, TcAttachMode};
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
        let mode = crate::ebpf::real::bindings::detect_tc_attach_mode().unwrap();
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
        // This classifier-only fixture has no transparent listener generation.
        backend.array_set("DATAPATH_STATE_MAP", 0, &1u32).unwrap();
        let program: &mut aya::programs::SchedClassifier = backend
            .startup_object_mut()
            .unwrap()
            .program_mut("wan_egress_l2")
            .unwrap()
            .try_into()
            .unwrap();
        let _tc_guard: Box<dyn std::any::Any> = match mode {
            TcAttachMode::Tcx => {
                let id = program
                    .attach(
                        c"lo",
                        aya::programs::tc::TcAttach::Tcx {
                            attach_type: aya::programs::TcAttachType::Egress,
                            order: Default::default(),
                        },
                    )
                    .unwrap();
                Box::new(program.take_link(id).unwrap())
            }
            TcAttachMode::Clsact => {
                let fd = program.fd().unwrap().as_fd().as_raw_fd();
                let handle = crate::ebpf::real::bindings::next_clsact_handle();
                netlink.tc_ensure_clsact(lo).unwrap();
                netlink
                    .tc_attach_bpf(
                        lo,
                        false,
                        fd,
                        "honk_wan_egress_l2",
                        crate::ebpf::real::bindings::HONK_CLSACT_PRIORITY,
                        handle,
                        true,
                    )
                    .unwrap();
                Box::new(
                    OwnedLink::Clsact(ClsactBinding {
                        ifindex: std::num::NonZeroU32::new(lo).unwrap(),
                        direction: Direction::Egress,
                        handle,
                        priority: crate::ebpf::real::bindings::HONK_CLSACT_PRIORITY,
                    })
                    .into_retired(),
                )
            }
        };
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
        let udp6 = std::net::UdpSocket::bind("[::1]:0").unwrap();
        udp6.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let sender6 =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
        registrar.register(sender6.as_fd()).unwrap();
        sender6
            .send_to(b"v6", &udp6.local_addr().unwrap().into())
            .unwrap();
        let (length, _) = udp6.recv_from(&mut received).unwrap();
        assert_eq!(&received[..length], b"v6");
        sender6.connect(&udp6.local_addr().unwrap().into()).unwrap();
        sender6.send(b"connect6").unwrap();
        let (length, _) = udp6.recv_from(&mut received).unwrap();
        assert_eq!(&received[..length], b"connect6");
        let tcp6 = std::net::TcpListener::bind("[::1]:0").unwrap();
        tcp6.set_nonblocking(true).unwrap();
        let client6 =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
        registrar.register(client6.as_fd()).unwrap();
        client6
            .connect_timeout(&tcp6.local_addr().unwrap().into(), Duration::from_secs(1))
            .unwrap();
        let (_accepted6, _) = tcp6.accept().unwrap();
        assert_unpublished(&backend);

        // A downstream SHOT distinguishes terminating PASS from TCX/clsact NEXT.
        let sentinel = append_drop_sentinel(lo, mode);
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

        publish_fallback(&mut backend, "direct");
        for (socket, payload) in [(&missing, b"missing".as_slice()), (&foreign, b"foreign")] {
            socket
                .send_to(payload, &udp.local_addr().unwrap().into())
                .unwrap();
            let (length, _) = udp.recv_from(&mut received).unwrap();
            assert_eq!(&received[..length], payload);
        }
        publish_fallback(&mut backend, "block");
        for foreign_owner in [false, true] {
            let socket =
                socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
            if foreign_owner {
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
                        &socket,
                        &SocketIdentity {
                            pid: std::process::id().checked_add(1).unwrap(),
                            pname: [0; 16],
                        },
                        0,
                    )
                    .unwrap();
            }
            socket
                .send_to(b"blocked", &udp.local_addr().unwrap().into())
                .unwrap();
            assert!(udp.recv_from(&mut received).is_err());
        }
        sender.set_mark(0).unwrap();
        sender
            .send_to(b"owned", &udp.local_addr().unwrap().into())
            .unwrap();
        let (length, _) = udp.recv_from(&mut received).unwrap();
        assert_eq!(&received[..length], b"owned");
    });
}

fn publish_fallback(backend: &mut RealEbpfBackend, fallback: &str) {
    let router = crate::routing::Router::new(&[], fallback).unwrap();
    let plan = crate::control::routing_matcher::RoutingPushPlan::compile(
        &router,
        &std::collections::HashMap::from([("direct".into(), 0), ("block".into(), 1)]),
        honk_config::types::DialMode::Ip,
    )
    .unwrap();
    backend.publish_routing_plan(&plan, &[]).unwrap();
}

fn append_drop_sentinel(
    ifindex: u32,
    mode: crate::ebpf::interface::TcAttachMode,
) -> Box<dyn std::any::Any> {
    use crate::ebpf::interface::{ClsactBinding, Direction, OwnedLink, TcAttachMode};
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
    match mode {
        TcAttachMode::Tcx => {
            let mut create: bpf_attr = unsafe { core::mem::zeroed() };
            create.link_create.__bindgen_anon_1.prog_fd = program.as_raw_fd() as u32;
            create.link_create.__bindgen_anon_2.target_ifindex = ifindex;
            create.link_create.attach_type = bpf_attach_type::BPF_TCX_EGRESS as u32;
            create.link_create.flags = BPF_F_AFTER;
            let link = unsafe { syscall::bpf_syscall(bpf_cmd::BPF_LINK_CREATE as _, &mut create) }
                .unwrap();
            Box::new(unsafe { std::os::fd::OwnedFd::from_raw_fd(link as i32) })
        }
        TcAttachMode::Clsact => {
            let priority = crate::ebpf::real::bindings::HONK_CLSACT_PRIORITY + 1;
            let handle = 0x484b_ff01;
            let mut nl = crate::netlink::NlSock::new().unwrap();
            nl.tc_ensure_clsact(ifindex).unwrap();
            nl.tc_attach_bpf(
                ifindex,
                false,
                program.as_raw_fd(),
                "drop_sentinel",
                priority,
                handle,
                true,
            )
            .unwrap();
            Box::new(
                OwnedLink::Clsact(ClsactBinding {
                    ifindex: std::num::NonZeroU32::new(ifindex).unwrap(),
                    direction: Direction::Egress,
                    handle,
                    priority,
                })
                .into_retired(),
            )
        }
    }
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
