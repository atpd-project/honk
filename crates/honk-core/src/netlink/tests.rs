use super::*;

#[test]
fn attr_alignment() {
    let mut buf = Vec::new();
    put_attr(&mut buf, IFLA_IFNAME, &Attr::Str("dae0".into()));
    // header 4 + payload 5 (with NUL) = 9 → aligned to 12
    assert_eq!(buf.len(), 12);
    assert_eq!(u16::from_ne_bytes([buf[0], buf[1]]), 9);
    assert_eq!(&buf[4..9], b"dae0\0");

    let mut buf = Vec::new();
    put_attr(&mut buf, RTA_OIF, &Attr::U32(7));
    assert_eq!(buf.len(), 8);
    assert_eq!(u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]), 7);
}

#[test]
fn nested_attr() {
    let mut buf = Vec::new();
    put_attr(
        &mut buf,
        IFLA_LINKINFO,
        &Attr::Nested(vec![
            (IFLA_INFO_KIND, Attr::Str("veth".into())),
            (IFLA_INFO_DATA, Attr::Bytes(vec![1, 2, 3])),
        ]),
    );
    let outer = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
    assert_eq!(buf.len(), align(outer));
    assert!(outer > 4);
}

#[test]
fn netkit_fallback_is_only_for_missing_driver() {
    assert!(netkit_unavailable(&io::Error::from_raw_os_error(
        libc::EOPNOTSUPP
    )));
    assert!(!netkit_unavailable(&io::Error::from_raw_os_error(
        libc::EINVAL
    )));
    assert!(!netkit_unavailable(&io::Error::from_raw_os_error(
        libc::EPERM
    )));
}

#[test]
fn sock_open_close() {
    let _ = NlSock::new().expect("netlink socket");
}

#[test]
fn tproxy_mark_default_matches_datapath() {
    assert_eq!(
        honk_config::config::DEFAULT_TPROXY_MARK,
        honk_ebpf_common::TPROXY_MARK
    );
}

#[test]
fn get_link_lo() {
    let mut nl = NlSock::new().unwrap();
    let (idx, _mac) = nl.get_link("lo").expect("lo must exist");
    assert_eq!(idx, 1);
}

/// Whether daens is unavailable or the switch succeeds, the calling
/// thread must come back in its original namespace (P1a regression).
#[test]
fn netns_with_daens_restores_namespace() {
    let before = std::fs::read_link("/proc/thread-self/ns/net").unwrap();
    let _ = crate::daens::with_daens_netns("test", || Ok(()));
    let after = std::fs::read_link("/proc/thread-self/ns/net").unwrap();
    assert_eq!(before, after);
}

fn rule_message(header: [u8; 12], attrs: &[(u16, Attr)]) -> Vec<u8> {
    let mut msg = header.to_vec();
    for (ty, attr) in attrs {
        put_attr(&mut msg, *ty, attr);
    }
    msg
}

#[test]
fn rule_parser_reads_wide_tables_and_selectors() {
    // netd's per-network table 1003 leaves RT_TABLE_COMPAT (252) in the header.
    let mut header = [0u8; 12];
    header[0] = FAM_V4;
    header[4] = 252;
    header[7] = FR_ACT_TO_TBL;
    let uid_range = [0u32, 99_999]
        .iter()
        .flat_map(|v| v.to_ne_bytes())
        .collect();
    let msg = rule_message(
        header,
        &[
            (FRA_PRIORITY, Attr::U32(13_000)),
            (FRA_TABLE, Attr::U32(1003)),
            (FRA_FWMARK, Attr::U32(0)),
            (FRA_FWMASK, Attr::U32(0x2_0000)),
            (FRA_IIFNAME, Attr::Str("lo".into())),
            (FRA_UID_RANGE, Attr::Bytes(uid_range)),
            (FRA_SUPPRESS_PREFIXLEN, Attr::U32(u32::MAX)),
        ],
    );
    let rule = parse_rule(&msg).unwrap();
    assert_eq!(
        rule,
        RuleSnapshot {
            priority: 13_000,
            action: FR_ACT_TO_TBL,
            table: 1003,
            fwmask: 0x2_0000,
            iifname: Some("lo".into()),
            uid_range: Some((0, 99_999)),
            ..Default::default()
        }
    );

    // A mark without a mask matches all bits; a suppressor and a port range are kept.
    let msg = rule_message(
        header,
        &[
            (FRA_FWMARK, Attr::U32(0x64)),
            (FRA_SUPPRESS_PREFIXLEN, Attr::U32(0)),
            (FRA_DPORT_RANGE, Attr::U32(0x0035_0035)),
        ],
    );
    let rule = parse_rule(&msg).unwrap();
    assert_eq!((rule.fwmark, rule.fwmask), (0x64, u32::MAX));
    assert_eq!(rule.suppress_prefixlen, Some(0));
    assert!(rule.other_selector);
    assert_eq!(rule.table, 252);
    assert!(parse_rule(&header[..8]).is_err());
}

#[test]
fn default_route_parser_keeps_table_type_oif_and_metric() {
    let rtmsg = |dst_len: u8, kind: u8| {
        let mut msg = vec![FAM_V4, dst_len, 0, 0, 252, 4, 0, kind];
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg
    };
    let mut msg = rtmsg(0, RTN_UNICAST);
    put_attr(&mut msg, RTA_TABLE, &Attr::U32(1021));
    put_attr(&mut msg, RTA_OIF, &Attr::U32(21));
    put_attr(&mut msg, RTA_PRIORITY, &Attr::U32(5));
    put_attr(&mut msg, RTA_GATEWAY, &Attr::Bytes(vec![192, 168, 90, 1]));
    assert_eq!(
        parse_default_route(&msg),
        Some(DefaultRoute {
            table: 1021,
            kind: RTN_UNICAST,
            oif: Some(21),
            metric: 5,
        })
    );
    let unreachable = rtmsg(0, 7);
    assert_eq!(
        parse_default_route(&unreachable),
        Some(DefaultRoute {
            table: 252,
            kind: 7,
            oif: None,
            metric: 0,
        })
    );
    assert_eq!(parse_default_route(&rtmsg(24, RTN_UNICAST)), None);
}

#[test]
fn dump_datagram_walks_messages_until_done() {
    let message = |kind: u16, seq: u32, payload: &[u8]| {
        let mut buf = ((16 + payload.len()) as u32).to_ne_bytes().to_vec();
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(payload);
        buf.resize(align(buf.len()), 0);
        buf
    };
    let mut datagram = message(RTM_NEWRULE, 7, &[0u8; 12]);
    datagram.extend(message(RTM_NEWRULE, 7, &[0u8; 12]));
    let mut seen = Vec::new();
    assert!(
        !parse_dump_datagram(&datagram, 7, |kind, msg| {
            seen.push((kind, msg.len()));
            Ok(())
        })
        .unwrap()
    );
    assert_eq!(seen, [(RTM_NEWRULE, 12), (RTM_NEWRULE, 12)]);
    datagram.extend(message(NLMSG_DONE, 7, &0i32.to_ne_bytes()));
    assert!(parse_dump_datagram(&datagram, 7, |_, _| Ok(())).unwrap());
    let error = message(NLMSG_ERROR, 7, &(-libc::EPERM).to_ne_bytes());
    assert_eq!(
        parse_dump_datagram(&error, 7, |_, _| Ok(()))
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );
}

/// (fwmark, fwmask, table) of every IPv4 rule in the current namespace.
fn rule_dump(nl: &mut NlSock) -> io::Result<Vec<(u32, u32, u32)>> {
    Ok(nl
        .dump_rules(FAM_V4)?
        .into_iter()
        .map(|rule| (rule.fwmark, rule.fwmask, rule.table))
        .collect())
}

/// Root-only roundtrip over every NlSock op the engine uses. Run with:
/// `just test-netns`.
#[test]
#[ignore = "requires root; run via just test-netns"]
fn netns_link_addr_route_rule_neigh_roundtrip() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: requires root");
        return;
    }
    const MARK: u32 = 0x0800_0099;
    const TABLE: u32 = 100;
    const DNS_MASK: u32 = !honk_ebpf_common::DNS_ROUTE_MARK_MASK;
    let mut nl = NlSock::new().unwrap();
    // Idempotent start: drop leftovers from an interrupted earlier run.
    let _ = nl.del_rule_fwmark(FAM_V4, MARK, u32::MAX, TABLE);
    let _ = nl.del_rule_fwmark(FAM_V4, MARK, DNS_MASK, TABLE);
    if let Ok((idx, _)) = nl.get_link("honkt0") {
        let _ = nl.del_link(idx);
    }
    let peer_ns = std::thread::spawn(|| -> io::Result<OwnedFd> {
        nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).map_err(io::Error::from)?;
        std::fs::File::open("/proc/thread-self/ns/net").map(OwnedFd::from)
    })
    .join()
    .unwrap()
    .unwrap();

    let result = (|| -> io::Result<()> {
        let kind = nl.add_link_pair_in("honkt0", "honkt1", Some(&peer_ns))?;
        eprintln!("created {kind:?} link pair");
        let (idx, _mac) = nl.get_link("honkt0")?;
        nl.set_link_up(idx, true)?;
        assert_eq!(
            nl.get_link("honkt1").map(|_| ()).unwrap_err().kind(),
            io::ErrorKind::NotFound,
            "the peer was created outside its namespace"
        );
        nl.addr_op(true, idx, FAM_V4, &[10, 254, 99, 1], 32)?;
        nl.add_route(
            FAM_V4,
            TABLE,
            ROUTE_UNICAST,
            SCOPE_LINK,
            PROTO_STATIC,
            Some((&[198, 51, 100, 0], 24)),
            None,
            Some(idx),
        )?;
        nl.add_rule_fwmark(FAM_V4, MARK, u32::MAX, TABLE)?;
        let rules = rule_dump(&mut nl)?;
        assert!(
            rules.contains(&(MARK, u32::MAX, TABLE)),
            "fwmark rule with full mask missing from dump: {rules:?}"
        );
        nl.add_rule_fwmark(FAM_V4, MARK, DNS_MASK, TABLE)?;
        assert!(rule_dump(&mut nl)?.contains(&(MARK, DNS_MASK, TABLE)));
        nl.del_rule_fwmark(FAM_V4, MARK, DNS_MASK, TABLE)?;
        let rules = rule_dump(&mut nl)?;
        assert!(rules.contains(&(MARK, u32::MAX, TABLE)));
        assert!(!rules.contains(&(MARK, DNS_MASK, TABLE)));
        nl.neigh_replace(idx, FAM_V4, &[198, 51, 100, 1], &[0x02, 0, 0, 0, 0, 1])?;
        Ok(())
    })();

    let _ = nl.del_rule_fwmark(FAM_V4, MARK, u32::MAX, TABLE);
    let _ = nl.del_rule_fwmark(FAM_V4, MARK, DNS_MASK, TABLE);
    if let Ok((idx, _)) = nl.get_link("honkt0") {
        let _ = nl.del_link(idx);
    }
    result.unwrap();
}

fn nla(ty: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&ty.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(align(out.len()), 0);
    out
}

fn nlmsg(ty: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
    out.extend_from_slice(&ty.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(body);
    out.resize(align(out.len()), 0);
    out
}

fn newlink(seq: u32, flags: u16, index: i32, arphrd: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&arphrd.to_ne_bytes());
    body.extend_from_slice(&index.to_ne_bytes());
    body.extend_from_slice(&0x1003u32.to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes());
    for attr in attrs {
        body.extend_from_slice(attr);
    }
    nlmsg(RTM_NEWLINK, flags, seq, &body)
}

fn cstr(text: &str) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

fn parse_all(buf: &[u8], seq: u32) -> io::Result<(bool, Vec<LinkSnapshot>)> {
    let mut links = Vec::new();
    parse_link_datagram(buf, seq, &mut links).map(|done| (done, links))
}

#[test]
fn link_dump_keeps_l3_link_without_mac() {
    let mut buf = newlink(7, 2, 5, 0xfffe, &[nla(IFLA_IFNAME, &cstr("wg0"))]);
    buf.extend(nlmsg(NLMSG_DONE, 2, 7, &0u32.to_ne_bytes()));
    let (done, links) = parse_all(&buf, 7).unwrap();
    assert!(done);
    assert_eq!(
        links,
        [LinkSnapshot {
            ifindex: NonZeroU32::new(5).unwrap(),
            name: "wg0".into(),
            arphrd: 0xfffe,
            flags: 0x1003,
            master: None,
            kind: None,
            mac: None,
        }]
    );
}

#[test]
fn link_dump_parses_master_kind_and_exact_mac() {
    let linkinfo = nla(IFLA_LINKINFO, &nla(IFLA_INFO_KIND, &cstr("bond")));
    let buf = newlink(
        3,
        2,
        9,
        ARPHRD_ETHER,
        &[
            nla(IFLA_IFNAME, &cstr("eth1")),
            nla(IFLA_MASTER, &4u32.to_ne_bytes()),
            nla(IFLA_ADDRESS, &[2, 0, 0, 0, 0, 1]),
            linkinfo,
        ],
    );
    let link = parse_all(&buf, 3).unwrap().1.remove(0);
    assert_eq!(link.master, NonZeroU32::new(4));
    assert_eq!(link.kind.as_deref(), Some("bond"));
    assert_eq!(link.mac, Some([2, 0, 0, 0, 0, 1]));

    // An IFLA_ADDRESS that is not 6 bytes (e.g. 8-byte tunnel address) is no MAC.
    let buf = newlink(
        3,
        2,
        9,
        ARPHRD_ETHER,
        &[nla(IFLA_IFNAME, &cstr("gre1")), nla(IFLA_ADDRESS, &[0; 4])],
    );
    assert_eq!(parse_all(&buf, 3).unwrap().1[0].mac, None);
}

#[test]
fn link_dump_interrupt_is_interrupted() {
    let buf = newlink(
        3,
        2 | NLM_F_DUMP_INTR,
        9,
        ARPHRD_ETHER,
        &[nla(IFLA_IFNAME, &cstr("eth0"))],
    );
    assert_eq!(
        parse_all(&buf, 3).unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    let done = nlmsg(NLMSG_DONE, 2 | NLM_F_DUMP_INTR, 3, &0u32.to_ne_bytes());
    assert_eq!(
        parse_all(&done, 3).unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
}

#[test]
fn link_dump_ignores_stale_sequence() {
    let buf = newlink(
        2,
        2 | NLM_F_DUMP_INTR,
        9,
        ARPHRD_ETHER,
        &[nla(IFLA_IFNAME, &cstr("eth0"))],
    );
    assert_eq!(parse_all(&buf, 3).unwrap(), (false, Vec::new()));
}

#[test]
fn link_dump_rejects_malformed_messages() {
    let name = nla(IFLA_IFNAME, &cstr("eth0"));
    let invalid = |buf: Vec<u8>| {
        assert_eq!(
            parse_all(&buf, 1).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        )
    };
    // attribute length overruns the message
    let mut truncated = name.clone();
    truncated[0..2].copy_from_slice(&40u16.to_ne_bytes());
    invalid(newlink(1, 2, 2, ARPHRD_ETHER, &[truncated]));
    // nested IFLA_INFO_KIND overruns IFLA_LINKINFO
    let mut kind = nla(IFLA_INFO_KIND, &cstr("bond"));
    kind[0..2].copy_from_slice(&40u16.to_ne_bytes());
    invalid(newlink(
        1,
        2,
        2,
        ARPHRD_ETHER,
        &[name.clone(), nla(IFLA_LINKINFO, &kind)],
    ));
    // wrong IFLA_MASTER width
    invalid(newlink(
        1,
        2,
        2,
        ARPHRD_ETHER,
        &[name.clone(), nla(IFLA_MASTER, &[1, 0])],
    ));
    // missing name, zero and negative index
    invalid(newlink(1, 2, 2, ARPHRD_ETHER, &[]));
    invalid(newlink(1, 2, 0, ARPHRD_ETHER, std::slice::from_ref(&name)));
    invalid(newlink(1, 2, -1, ARPHRD_ETHER, std::slice::from_ref(&name)));
    // ifinfomsg shorter than 16 bytes, and a header longer than the datagram
    invalid(nlmsg(RTM_NEWLINK, 2, 1, &[0; 8]));
    let mut long = newlink(1, 2, 2, ARPHRD_ETHER, &[name]);
    long.truncate(long.len() - 4);
    invalid(long);
}

#[test]
fn link_dump_kernel_error_is_os_error() {
    let buf = nlmsg(
        NLMSG_ERROR,
        0,
        1,
        &[(-libc::EPERM).to_ne_bytes(), [0; 4]].concat(),
    );
    assert_eq!(
        parse_all(&buf, 1).unwrap_err().raw_os_error(),
        Some(libc::EPERM)
    );
}
