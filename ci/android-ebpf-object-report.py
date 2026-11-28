#!/usr/bin/env python3
"""Report verifier-relevant call sites in a honk eBPF ELF object.

The Android port uses this report to distinguish source-level candidates from
code that LLVM actually emitted into a shipped TC program.  It intentionally
parses the relocatable ELF directly so the report does not depend on a host
binutils build knowing the BPF architecture.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path


SHT_SYMTAB = 2
SHT_REL = 9
STT_FUNC = 2
STT_SECTION = 3
R_BPF_INSN_DISP32 = 10
EM_BPF = 247

TC_PROGRAMS = (
    "lan_ingress_l2",
    "lan_ingress_l3",
    "lan_egress_l2",
    "lan_egress_l3",
    "wan_ingress_l2",
    "wan_ingress_l3",
    "wan_egress_l2",
    "wan_egress_l3",
    "dae0peer_ingress",
    "dae0_ingress",
)
LIBC_CALLS = ("memset", "memcpy", "memmove")
FORBIDDEN_REACHABLE_FUNCTIONS = ("zero_in_place_volatile",)

# Baseline from android@1a6fbda2, built with the repository-pinned eBPF
# toolchain. Verifier-shape work may lower these values but must not add a new
# loop or libc call to a shipped TC chain.
OBJECT_SHAPE_CEILINGS = {
    "lan_ingress_l2": (345, 74, 0, 7),
    "lan_ingress_l3": (345, 74, 0, 7),
    "lan_egress_l2": (73, 16, 0, 6),
    "lan_egress_l3": (73, 16, 0, 6),
    "wan_ingress_l2": (60, 16, 0, 6),
    "wan_ingress_l3": (60, 16, 0, 6),
    "wan_egress_l2": (260, 47, 0, 7),
    "wan_egress_l3": (257, 50, 0, 7),
    "dae0peer_ingress": (3, 0, 0, 0),
    "dae0_ingress": (38, 9, 0, 6),
}


@dataclass(frozen=True)
class Section:
    index: int
    name: str
    type: int
    offset: int
    size: int
    link: int
    info: int
    entry_size: int


@dataclass(frozen=True)
class Symbol:
    index: int
    name: str
    type: int
    binding: int
    section_index: int
    value: int
    size: int


def c_string(data: bytes, offset: int) -> str:
    if offset >= len(data):
        raise ValueError(f"string offset {offset} is outside a {len(data)}-byte table")
    end = data.find(b"\0", offset)
    if end < 0:
        raise ValueError("unterminated ELF string")
    return data[offset:end].decode("utf-8", errors="replace")


class EbpfElf:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        if len(self.data) < 64 or self.data[:4] != b"\x7fELF":
            raise ValueError(f"{path} is not an ELF file")
        if self.data[4] != 2 or self.data[5] != 1:
            raise ValueError("expected a little-endian ELF64 object")

        header = struct.unpack_from("<16sHHIQQQIHHHHHH", self.data)
        elf_type, machine = header[1], header[2]
        if elf_type != 1 or machine != EM_BPF:
            raise ValueError(f"expected relocatable eBPF ELF, got type={elf_type} machine={machine}")
        section_offset = header[6]
        section_entry_size = header[11]
        section_count = header[12]
        section_names_index = header[13]
        if section_entry_size != 64 or not section_count:
            raise ValueError("unsupported ELF section table")

        raw_sections = [
            struct.unpack_from("<IIQQQQIIQQ", self.data, section_offset + index * 64)
            for index in range(section_count)
        ]
        names_header = raw_sections[section_names_index]
        names = self.data[names_header[4] : names_header[4] + names_header[5]]
        self.sections = [
            Section(
                index=index,
                name=c_string(names, raw[0]),
                type=raw[1],
                offset=raw[4],
                size=raw[5],
                link=raw[6],
                info=raw[7],
                entry_size=raw[9],
            )
            for index, raw in enumerate(raw_sections)
        ]

        symtabs = [section for section in self.sections if section.type == SHT_SYMTAB]
        if len(symtabs) != 1:
            raise ValueError(f"expected one symbol table, found {len(symtabs)}")
        self.symtab = symtabs[0]
        if self.symtab.entry_size != 24 or self.symtab.size % 24:
            raise ValueError("unsupported ELF symbol table")
        strings_section = self.sections[self.symtab.link]
        strings = self.slice(strings_section)
        self.symbols = []
        for index, offset in enumerate(range(0, self.symtab.size, 24)):
            name_offset, info, _, section_index, value, size = struct.unpack_from(
                "<IBBHQQ", self.data, self.symtab.offset + offset
            )
            symbol_type = info & 0x0F
            name = c_string(strings, name_offset)
            if symbol_type == STT_SECTION and not name and section_index < len(self.sections):
                name = self.sections[section_index].name
            self.symbols.append(
                Symbol(
                    index=index,
                    name=name,
                    type=symbol_type,
                    binding=info >> 4,
                    section_index=section_index,
                    value=value,
                    size=size,
                )
            )

        self.functions_by_section: dict[int, list[Symbol]] = defaultdict(list)
        for symbol in self.symbols:
            if symbol.type == STT_FUNC and symbol.size:
                self.functions_by_section[symbol.section_index].append(symbol)
        for functions in self.functions_by_section.values():
            functions.sort(key=lambda symbol: (symbol.value, symbol.size, symbol.index))

    def slice(self, section: Section) -> bytes:
        end = section.offset + section.size
        if end > len(self.data):
            raise ValueError(f"section {section.name} extends beyond the object")
        return self.data[section.offset:end]

    def containing_function(self, section_index: int, offset: int) -> Symbol | None:
        matches = [
            symbol
            for symbol in self.functions_by_section.get(section_index, ())
            if symbol.value <= offset < symbol.value + symbol.size
        ]
        return min(matches, key=lambda symbol: symbol.size) if matches else None

    def function_at(self, section_index: int, offset: int) -> Symbol | None:
        matches = [
            symbol
            for symbol in self.functions_by_section.get(section_index, ())
            if symbol.value == offset
        ]
        return min(matches, key=lambda symbol: symbol.size) if matches else None

    def backward_jump_offsets(self, function: Symbol) -> list[int]:
        section = self.sections[function.section_index]
        offsets = []
        for offset in range(function.value, function.value + function.size, 8):
            opcode, _, jump_offset, _ = struct.unpack_from(
                "<BBhi", self.data, section.offset + offset
            )
            instruction_class = opcode & 0x07
            operation = opcode & 0xF0
            if (
                instruction_class in (0x05, 0x06)
                and operation not in (0x80, 0x90)
                and jump_offset < 0
            ):
                offsets.append(offset - function.value)
        return offsets

    def call_graph(self) -> tuple[dict[int, list[int]], list[str]]:
        relocated_calls: dict[tuple[int, int], Symbol] = {}
        unresolved: list[str] = []
        for relocations in self.sections:
            if relocations.type != SHT_REL:
                continue
            if relocations.link != self.symtab.index or relocations.entry_size != 16:
                raise ValueError(f"unsupported relocation table {relocations.name}")
            target_section = self.sections[relocations.info]
            for offset in range(0, relocations.size, 16):
                relocation_offset, relocation_info = struct.unpack_from(
                    "<QQ", self.data, relocations.offset + offset
                )
                symbol_index = relocation_info >> 32
                relocation_type = relocation_info & 0xFFFF_FFFF
                if relocation_type != R_BPF_INSN_DISP32:
                    continue
                callee = self.symbols[symbol_index]
                if callee.type == STT_SECTION and callee.name == ".text":
                    instruction = target_section.offset + relocation_offset
                    if instruction + 8 > len(self.data):
                        raise ValueError("call relocation points outside its section")
                    opcode, registers, _, immediate = struct.unpack_from(
                        "<BBhi", self.data, instruction
                    )
                    if opcode != 0x85 or registers >> 4 != 1:
                        raise ValueError(
                            f"{target_section.name}+0x{relocation_offset:x} is not a BPF-to-BPF call"
                        )
                    callee_offset = (immediate + 1) * 8
                    callee = self.function_at(callee.section_index, callee_offset)
                    if callee is None:
                        unresolved.append(
                            f"{target_section.name}+0x{relocation_offset:x}: "
                            f"no .text function at 0x{callee_offset:x}"
                        )
                        continue
                if callee.type != STT_FUNC:
                    unresolved.append(
                        f"{target_section.name}+0x{relocation_offset:x}: "
                        f"call target {callee.name or '<unnamed>'} is not a function"
                    )
                    continue
                key = (target_section.index, relocation_offset)
                if key in relocated_calls:
                    unresolved.append(
                        f"{target_section.name}+0x{relocation_offset:x}: duplicate call relocation"
                    )
                    continue
                relocated_calls[key] = callee

        edges: dict[int, list[int]] = defaultdict(list)
        seen_relocations: set[tuple[int, int]] = set()
        for section_index, functions in self.functions_by_section.items():
            section = self.sections[section_index]
            for caller in functions:
                if caller.value % 8 or caller.size % 8:
                    unresolved.append(f"{symbol_label(self, caller)}: unaligned BPF function")
                    continue
                for call_offset in range(caller.value, caller.value + caller.size, 8):
                    instruction = section.offset + call_offset
                    if instruction + 8 > section.offset + section.size:
                        unresolved.append(f"{symbol_label(self, caller)}: extends beyond its section")
                        break
                    opcode, registers, _, immediate = struct.unpack_from(
                        "<BBhi", self.data, instruction
                    )
                    if opcode != 0x85 or registers >> 4 != 1:
                        continue
                    key = (section_index, call_offset)
                    callee = relocated_calls.get(key)
                    if callee is not None:
                        seen_relocations.add(key)
                    else:
                        callee_offset = call_offset + 8 + immediate * 8
                        if callee_offset < 0 or callee_offset % 8:
                            unresolved.append(
                                f"{section.name}+0x{call_offset:x}: invalid pseudo-call target "
                                f"0x{callee_offset:x}"
                            )
                            continue
                        callee = self.function_at(section_index, callee_offset)
                        if callee is None:
                            unresolved.append(
                                f"{section.name}+0x{call_offset:x}: no function at resolved "
                                f"pseudo-call target 0x{callee_offset:x}"
                            )
                            continue
                    edges[caller.index].append(callee.index)

        for key in sorted(set(relocated_calls) - seen_relocations):
            section = self.sections[key[0]]
            unresolved.append(
                f"{section.name}+0x{key[1]:x}: call relocation is not inside a pseudo-call"
            )
        return edges, unresolved


def symbol_label(elf: EbpfElf, symbol: Symbol) -> str:
    return symbol.name or f"{elf.sections[symbol.section_index].name}+0x{symbol.value:x}"


def program_report(elf: EbpfElf, edges: dict[int, list[int]], root: Symbol) -> dict[str, object]:
    reachable: set[int] = set()
    pending = [root.index]
    while pending:
        symbol_index = pending.pop()
        if symbol_index in reachable:
            continue
        reachable.add(symbol_index)
        pending.extend(edges.get(symbol_index, ()))

    calls = Counter()
    callers: dict[str, Counter[str]] = {name: Counter() for name in LIBC_CALLS}
    for caller_index in reachable:
        caller = elf.symbols[caller_index]
        for callee_index in edges.get(caller_index, ()):
            callee = elf.symbols[callee_index]
            if callee.name in LIBC_CALLS:
                calls[callee.name] += 1
                callers[callee.name][symbol_label(elf, caller)] += 1

    functions = [elf.symbols[index] for index in reachable]
    backward_jump_callers = {
        symbol_label(elf, function): offsets
        for function in functions
        if (offsets := elf.backward_jump_offsets(function))
    }
    forbidden_functions = sorted(
        symbol_label(elf, function)
        for function in functions
        if any(fragment in function.name for fragment in FORBIDDEN_REACHABLE_FUNCTIONS)
    )
    return {
        "section": elf.sections[root.section_index].name,
        "offset": root.value,
        "size_bytes": root.size,
        "static_instructions": root.size // 8,
        "reachable_static_instructions": sum(function.size // 8 for function in functions),
        "reachable_functions": len(functions),
        "reachable_local_functions": sum(function.binding == 0 for function in functions),
        "reachable_global_functions": sum(function.binding != 0 for function in functions),
        "backward_jumps": sum(len(offsets) for offsets in backward_jump_callers.values()),
        "backward_jump_callers": backward_jump_callers,
        "forbidden_functions": forbidden_functions,
        "libc_calls": {name: calls[name] for name in LIBC_CALLS},
        "libc_callers": {
            name: dict(sorted(callers[name].items())) for name in LIBC_CALLS if callers[name]
        },
        "subprograms": sorted(
            symbol_label(elf, function) for function in functions if function.index != root.index
        ),
    }


def render_markdown(report: dict[str, object]) -> str:
    lines = [
        "# Android eBPF object report",
        "",
        f"- SHA-256: `{report['sha256']}`",
        f"- Size: {report['size_bytes']} bytes",
        "- Scope: static ELF instructions and the resolved BPF pseudo-call graph; this is not a verifier-load or device datapath result.",
        "",
        "| TC program | own insns | reachable static insns | functions (local/global) | backward jumps | memset | memcpy | memmove |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    programs = report["programs"]
    assert isinstance(programs, dict)
    for name in TC_PROGRAMS:
        item = programs[name]
        assert isinstance(item, dict)
        calls = item["libc_calls"]
        assert isinstance(calls, dict)
        lines.append(
            f"| `{name}` | {item['static_instructions']} | "
            f"{item['reachable_static_instructions']} | {item['reachable_functions']} "
            f"({item['reachable_local_functions']}/{item['reachable_global_functions']}) | "
            f"{item['backward_jumps']} | "
            f"{calls['memset']} | {calls['memcpy']} | {calls['memmove']} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("object", type=Path)
    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--markdown", type=Path, required=True)
    args = parser.parse_args()

    elf = EbpfElf(args.object)
    section_names = {section.name for section in elf.sections}
    if ".BTF" not in section_names or ".BTF.ext" not in section_names:
        raise SystemExit("eBPF object is missing .BTF or .BTF.ext")
    roots_by_name: dict[str, list[Symbol]] = defaultdict(list)
    for functions in elf.functions_by_section.values():
        for function in functions:
            if function.name in TC_PROGRAMS:
                roots_by_name[function.name].append(function)
    for name in TC_PROGRAMS:
        if len(roots_by_name[name]) != 1:
            raise SystemExit(f"expected exactly one {name} function, found {len(roots_by_name[name])}")

    edges, unresolved = elf.call_graph()
    if unresolved:
        raise SystemExit("unresolved BPF calls:\n" + "\n".join(unresolved))
    report: dict[str, object] = {
        "schema": 2,
        "sha256": hashlib.sha256(elf.data).hexdigest(),
        "size_bytes": len(elf.data),
        "programs": {
            name: program_report(elf, edges, roots_by_name[name][0]) for name in TC_PROGRAMS
        },
    }
    forbidden = []
    for name, item in report["programs"].items():
        forbidden.extend(f"{name}: {function}" for function in item["forbidden_functions"])
    if forbidden:
        raise SystemExit(
            "volatile zero helper remained reachable instead of being fully inlined:\n"
            + "\n".join(forbidden)
        )
    exceeded = []
    for name, item in report["programs"].items():
        calls = item["libc_calls"]
        actual = (
            item["backward_jumps"],
            calls["memset"],
            calls["memcpy"],
            calls["memmove"],
        )
        ceiling = OBJECT_SHAPE_CEILINGS[name]
        for label, value, maximum in zip(
            ("backward jumps", "memset", "memcpy", "memmove"), actual, ceiling
        ):
            if value > maximum:
                exceeded.append(f"{name}: {label} {value} exceeds baseline {maximum}")
    if exceeded:
        raise SystemExit("eBPF object shape regressed:\n" + "\n".join(exceeded))

    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.markdown.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    markdown = render_markdown(report)
    args.markdown.write_text(markdown, encoding="utf-8")
    print(markdown, end="")


if __name__ == "__main__":
    main()
