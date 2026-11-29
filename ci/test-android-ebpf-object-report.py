#!/usr/bin/env python3
"""Check the object gate with independent instruction/control-flow fixtures."""

import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest


spec = importlib.util.spec_from_file_location(
    "android_ebpf_report", Path(__file__).with_name("android-ebpf-object-report.py")
)
report = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = report
spec.loader.exec_module(report)


def insn(opcode, offset=0, immediate=0, registers=0):
    return struct.pack("<BBhi", opcode, registers, offset, immediate)


EXIT = insn(0x95)
NOP = insn(0xB7)


class ControlFlowTests(unittest.TestCase):
    def test_backward_acyclic_layout(self):
        # 0 -> 2 -> 1 (exit), despite the negative offset at 2.
        code = insn(0x05, 1) + EXIT + insn(0x05, -2)
        self.assertEqual(report.cyclic_control_flow(code), (0, 0))

    def test_cycle_structures(self):
        for code, expected in (
            (insn(0x05, -1), (1, 1)),
            (NOP + insn(0x15, -2) + EXIT, (1, 1)),
            (NOP + insn(0x05, -2), (1, 1)),
            (NOP + insn(0x15, -2) + insn(0x15, -2) + EXIT, (1, 2)),
            (NOP + insn(0x15, -2) + NOP + insn(0x15, -2) + EXIT, (2, 2)),
        ):
            with self.subTest(code=code.hex()):
                self.assertEqual(report.cyclic_control_flow(code), expected)

    def test_duplicate_conditional_edges_do_not_add_rank(self):
        self.assertEqual(report.cyclic_control_flow(insn(0x15) + insn(0x05, -2)), (1, 1))

    def test_long_jumps_use_immediate(self):
        self.assertEqual(report.cyclic_control_flow(insn(0x06, immediate=-1)), (1, 1))
        code = insn(0x06, immediate=1) + EXIT + insn(0x06, immediate=-2)
        self.assertEqual(report.cyclic_control_flow(code), (0, 0))

    def test_calls_fall_through_without_following_the_immediate(self):
        for registers in (0, 0x10):
            code = insn(0x85, immediate=-1, registers=registers) + EXIT
            self.assertEqual(report.cyclic_control_flow(code), (0, 0))

    def test_ld_imm64_payload_is_not_an_instruction(self):
        code = insn(0x18) + insn(0x05, -1) + EXIT
        self.assertEqual(report.cyclic_control_flow(code), (0, 0))

    def test_invalid_successors_or_truncation_are_rejected(self):
        for code in (
            b"", b"\x95", insn(0x18), NOP, insn(0x05, 1) + EXIT,
            insn(0x05, -2), insn(0x06, immediate=20) + EXIT,
            insn(0x05, 1) + insn(0x18) + insn(0) + EXIT,
        ):
            with self.subTest(code=code.hex()), self.assertRaises(ValueError):
                report.cyclic_control_flow(code)

    def test_large_function_does_not_recurse(self):
        self.assertEqual(report.cyclic_control_flow(NOP * 10000 + EXIT), (0, 0))

    def test_report_and_gate_reject_a_planted_cycle(self):
        elf = report.EbpfElf.__new__(report.EbpfElf)
        elf.data = EXIT
        elf.sections = [report.Section(0, "classifier/test", 1, 0, 8, 0, 0, 0)]
        root = report.Symbol(0, "dae0peer_ingress", 2, 1, 0, 0, 8)
        elf.symbols = [root]
        clean = report.program_report(elf, {}, root)
        programs = {name: dict(clean) for name in report.TC_PROGRAMS}
        self.assertEqual(report.shape_errors(programs), [])
        elf.data = insn(0x05, -1)
        programs[root.name] = report.program_report(elf, {}, root)
        self.assertEqual(report.shape_errors(programs), [
            "dae0peer_ingress: cycle rank 1 exceeds baseline 0"
        ])
        programs[root.name] = clean | {"libc_calls": {"memset": 1, "memcpy": 0, "memmove": 0}}
        self.assertIn("memset 1 exceeds baseline 0", report.shape_errors(programs)[0])

    def test_empty_program_selection_cannot_pass(self):
        with self.assertRaises(ValueError):
            report.shape_errors({})

    @unittest.skipUnless(os.environ.get("HONK_TEST_EBPF_OBJECT"), "requires a built eBPF object")
    def test_real_object_gate_exit_codes(self):
        original = Path(os.environ["HONK_TEST_EBPF_OBJECT"])
        elf = report.EbpfElf(original)
        root, = [symbol for symbol in elf.symbols if symbol.name == "dae0peer_ingress"]
        end = elf.sections[root.section_index].offset + root.value + root.size - 8
        self.assertEqual(elf.data[end:end + 8], EXIT)
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            mutant = directory / "object"

            def check(path):
                return subprocess.run([
                    sys.executable, str(Path(__file__).with_name("android-ebpf-object-report.py")),
                    str(path), "--json", str(directory / "report.json"),
                    "--markdown", str(directory / "report.md"),
                ], capture_output=True, text=True, timeout=30)

            clean = check(original)
            self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
            for name in report.WAN_GLOBAL_SUBPROGRAMS:
                symbol, = [item for item in elf.symbols if item.name == name]
                binding_offset = elf.symtab.offset + symbol.index * 24 + 4
                mutated = bytearray(elf.data)
                mutated[binding_offset] = report.STT_FUNC
                mutant.write_bytes(mutated)
                local = check(mutant)
                self.assertEqual(local.returncode, 1, local.stdout + local.stderr)
                self.assertIn(f"{name}: ELF binding 0", local.stderr)
            mutant.write_bytes(elf.data[:end] + insn(0x05, -1) + elf.data[end + 8:])
            cycle = check(mutant)
            self.assertEqual(cycle.returncode, 1, cycle.stdout + cycle.stderr)
            self.assertIn("cycle rank 1 exceeds baseline 0", cycle.stderr)
            mutant.write_bytes(b"not an ELF object")
            invalid = check(mutant)
            self.assertEqual(invalid.returncode, 2, invalid.stdout + invalid.stderr)


if __name__ == "__main__":
    unittest.main()
