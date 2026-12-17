//! Real-kernel proofs for the `clsact` TC attachment fallback.

use super::*;
use crate::ebpf::{DatapathCheck, DatapathObservationError};

fn load_dummy_tc_prog() -> io::Result<(OwnedFd, u32)> {
    let insns: [u8; 16] = [0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0];
    let mut load: bpf_attr = unsafe { core::mem::zeroed() };
    load.__bindgen_anon_3.prog_type = bpf_prog_type::BPF_PROG_TYPE_SCHED_CLS as u32;
    load.__bindgen_anon_3.insn_cnt = 2;
    load.__bindgen_anon_3.insns = insns.as_ptr() as u64;
    load.__bindgen_anon_3.license = c"GPL".as_ptr() as u64;
    let program = unsafe { syscall::bpf_syscall(bpf_cmd::BPF_PROG_LOAD as _, &mut load) }
        .map_err(|errno| io::Error::from_raw_os_error(errno as i32))?;
    let fd = unsafe { OwnedFd::from_raw_fd(program as i32) };
    let prog_id = owner::program_id(&fd)?;
    Ok((fd, prog_id))
}

fn attach_foreign_clsact(ifindex: u32, direction: Direction, priority: u16, handle: u32) -> u32 {
    let (fd, prog_id) = load_dummy_tc_prog().unwrap();
    let mut nl = NlSock::new().unwrap();
    nl.tc_ensure_clsact(ifindex).unwrap();
    nl.tc_attach_bpf(
        ifindex,
        direction == Direction::Ingress,
        fd.as_raw_fd(),
        "foreign_filter",
        priority,
        handle,
        true,
    )
    .unwrap();
    prog_id
}

#[test]
#[ignore = "requires root; run via just test-netns"]
fn clsact_attach_replace_remove_and_foreign_preservation() {
    private_netns(|| {
        let mut lab = Lab::new_clsact();
        let ifindex = lab.veth("hbc_a", "hbc_ap");
        let foreign_prog = attach_foreign_clsact(ifindex, Direction::Ingress, 10, 0x100);

        let round = lab.round(&["hbc_a"], &[]);
        assert!(round.settled() && round.added.len() == 2, "{round:?}");
        lab.assert_truthful();

        let key_in = (ifindex, Direction::Ingress);
        let key_out = (ifindex, Direction::Egress);
        let handles = (lab.owned()[&key_in].1, lab.owned()[&key_out].1);

        let seen = |lab: &Lab| {
            let mut found: Vec<_> = lab
                .backend
                .observe_datapath()
                .attachments
                .into_iter()
                .filter(|a| a.interface == "hbc_a")
                .map(|a| (a.egress, a.program, a.state))
                .collect();
            found.sort_by_key(|(egress, program, _)| (*egress, program.clone()));
            found
        };
        assert_eq!(
            seen(&lab),
            vec![
                (false, "lan_ingress_l2".to_owned(), DatapathCheck::Verified),
                (true, "lan_egress_l2".to_owned(), DatapathCheck::Verified),
            ]
        );

        let round = lab.round(&[], &["hbc_a"]);
        assert!(
            round.settled() && round.reprogrammed.len() == 2,
            "{round:?}"
        );
        assert_eq!(
            (lab.owned()[&key_in].1, lab.owned()[&key_out].1),
            handles,
            "clsact reprogram keeps handle"
        );
        lab.assert_truthful();
        assert_eq!(
            seen(&lab),
            vec![
                (false, "wan_ingress_l2".to_owned(), DatapathCheck::Verified),
                (true, "wan_egress_l2".to_owned(), DatapathCheck::Verified),
            ]
        );
        assert!(lab.round(&[], &["hbc_a"]).unchanged());

        let round = lab.round(&[], &[]);
        assert!(
            round.settled() && round.removed.len() == 2 && round.closed == 2,
            "{round:?}"
        );
        assert!(seen(&lab).is_empty());

        let remaining = crate::netlink::dump_cls_bpf_filters(ifindex, true).unwrap();
        assert_eq!(
            remaining.len(),
            1,
            "foreign filter must remain: {remaining:?}"
        );
        assert_eq!(remaining[0].handle, 0x100);
        assert_eq!(remaining[0].prog_id, foreign_prog);
        assert_eq!(remaining[0].name, "foreign_filter");
        assert!(
            crate::netlink::dump_cls_bpf_filters(ifindex, false)
                .unwrap()
                .is_empty()
        );
    });
}

#[test]
#[ignore = "requires root; run via just test-netns"]
fn clsact_moved_device_and_observation_detects_missing_filter() {
    private_netns(|| {
        let mut lab = Lab::new_clsact();
        let ifindex = lab.veth("hbcm_a", "hbcm_ap");
        let away = fresh_netns();

        let round = lab.round(&["hbcm_a"], &[]);
        assert!(round.settled() && round.added.len() == 2, "{round:?}");
        let key_in = (ifindex, Direction::Ingress);
        let key_out = (ifindex, Direction::Egress);
        let old = (lab.owned()[&key_in].1, lab.owned()[&key_out].1);

        lab.netlink.set_link_netns_fd(ifindex, &away).unwrap();
        let index = ifindex.to_string();
        ip(&[
            "link", "add", "name", "hbcm_a", "index", &index, "type", "veth", "peer", "name",
            "hbcm_c",
        ]);

        let observation = lab.backend.observe_datapath();
        assert!(
            observation
                .errors
                .contains(&DatapathObservationError::Hooks),
            "missing clsact filters must report a hook error: {observation:?}"
        );

        let round = lab.round(&["hbcm_a"], &[]);
        assert!(
            round.settled() && round.added.len() == 2 && round.closed == 2,
            "{round:?}"
        );
        let new = (lab.owned()[&key_in].1, lab.owned()[&key_out].1);
        assert!(new.0 != old.0 && new.1 != old.1, "old {old:?}, new {new:?}");
        lab.assert_truthful();
    });
}

#[test]
#[ignore = "requires root; run via just test-netns"]
fn clsact_sweeps_stale_honk_filters_and_deletes_only_owned_programs() {
    private_netns(|| {
        let mut lab = Lab::new_clsact();
        let ifindex = lab.veth("hbs_a", "hbs_ap");
        let priority = crate::ebpf::real::bindings::HONK_CLSACT_PRIORITY;
        let (stale, _) = load_dummy_tc_prog().unwrap();
        let mut nl = NlSock::new().unwrap();
        nl.tc_ensure_clsact(ifindex).unwrap();
        nl.tc_attach_bpf(
            ifindex,
            true,
            stale.as_raw_fd(),
            "honk_stale",
            priority,
            0x484b_fff0,
            true,
        )
        .unwrap();
        let foreign_prog = attach_foreign_clsact(ifindex, Direction::Ingress, priority, 0x200);

        let round = lab.round(&["hbs_a"], &[]);
        assert!(round.settled(), "{round:?}");
        let filters = crate::netlink::dump_cls_bpf_filters(ifindex, true).unwrap();
        assert!(
            !filters.iter().any(|f| f.name == "honk_stale"),
            "{filters:?}"
        );
        assert!(
            filters.iter().any(|f| f.prog_id == foreign_prog),
            "{filters:?}"
        );

        // A handle held by a foreign filter is not ours to delete.
        let deleted = crate::netlink::tc_del_owned_bpf(ifindex, true, priority, 0x200).unwrap();
        assert!(!deleted);
        let filters = crate::netlink::dump_cls_bpf_filters(ifindex, true).unwrap();
        assert!(filters.iter().any(|f| f.handle == 0x200), "{filters:?}");
    });
}
