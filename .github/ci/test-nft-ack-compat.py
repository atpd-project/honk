#!/usr/bin/env python3
"""Run the nftables wire regressions and independently ablate their fixes."""

from pathlib import Path
import subprocess


SOURCE = Path("crates/honk-nfqueue/src/rules.rs")
COMMON = ["cargo", "test", "--locked", "-p", "honk-nfqueue", "--lib"]
TRANSACTION = "rules::tests::transactions_complete_without_batch_end_acknowledgements"
WIRE = "rules::tests::every_nft_transaction_operation_requests_an_ack"
COMMIT = "rules::tests::commit_failure_is_not_hidden_by_successful_operation_acknowledgements"


def run(arguments):
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=600)
    print(result.stdout, end="", flush=True)
    print(result.stderr, end="", flush=True)
    return result


def main():
    original = SOURCE.read_bytes()
    source = original.decode()
    for test in (TRANSACTION, WIRE, COMMIT):
        listing = run(COMMON + [test, "--", "--exact", "--list", "--format", "terse"])
        assert listing.returncode == 0 and f"{test}: test" in listing.stdout.splitlines()
    assert run(COMMON + ["--", "--test-threads=1"]).returncode == 0
    mutations = (
        (
            "installation ACK count",
            "&request, sequence, 3)?;",
            "&request, sequence, 4)?;",
            TRANSACTION,
            "install with operation ACKs",
            True,
        ),
        (
            "deletion ACK count",
            "&request, sequence, 1) {",
            "&request, sequence, 2) {",
            TRANSACTION,
            "delete with one operation ACK",
            True,
        ),
        (
            "batch-end ACK flag",
            "netlink::NFNL_MSG_BATCH_END,\n        netlink::NLM_F_REQUEST,",
            "netlink::NFNL_MSG_BATCH_END,\n        netlink::NLM_F_REQUEST | netlink::NLM_F_ACK,",
            WIRE,
            "batch delimiters cannot request ACKs",
            False,
        ),
    )
    try:
        for label, before, after, test, failure, timed_out in mutations:
            assert source.count(before) == 1, f"ambiguous ablation: {label}"
            SOURCE.write_text(source.replace(before, after))
            result = run(COMMON + [test, "--", "--exact", "--test-threads=1"])
            output = result.stdout + result.stderr
            assert result.returncode == 101, f"ablation did not fail as a test: {label}"
            assert "test result: FAILED. 0 passed; 1 failed;" in output
            assert failure in output, f"wrong failure: {label}"
            if timed_out:
                assert "WouldBlock" in output or "TimedOut" in output
            print(f"Confirmed regression: {label}", flush=True)
            SOURCE.write_bytes(original)
    finally:
        SOURCE.write_bytes(original)


if __name__ == "__main__":
    main()
