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
import sys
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
LAN_GLOBAL_SUBPROGRAMS = (
    "honk_lan_ingress_prelude",
    "honk_lan_ingress_tcp",
    "honk_lan_ingress_udp_pre",
    "honk_lan_ingress_udp_route",
)
WAN_GLOBAL_SUBPROGRAMS = (
    "honk_wan_egress_prelude",
    "honk_wan_egress_tcp",
    "honk_wan_egress_udp",
)
GLOBAL_FAMILIES = (
    (("lan_ingress_l2", "lan_ingress_l3"), LAN_GLOBAL_SUBPROGRAMS),
    (("wan_egress_l2", "wan_egress_l3"), WAN_GLOBAL_SUBPROGRAMS),
)
LIBC_CALLS = ("memset", "memcpy", "memmove")
FORBIDDEN_REACHABLE_FUNCTIONS = ("zero_in_place_volatile",)

# Cycle-rank baseline from android@792b0c7e; libc ceilings from android@de1e6948,
# where every remaining memset call was a byte loop the verifier walked.
# Negative offsets also occur in acyclic layouts and are reported separately.
# These static proxies do not predict verifier instruction budgets.
OBJECT_SHAPE_CEILINGS = {
    "lan_ingress_l2": (19, 0, 0, 7),
    "lan_ingress_l3": (19, 0, 0, 7),
    "lan_egress_l2": (11, 0, 0, 6),
    "lan_egress_l3": (11, 0, 0, 6),
    "wan_ingress_l2": (11, 0, 0, 6),
    "wan_ingress_l3": (11, 0, 0, 6),
    "wan_egress_l2": (15, 0, 0, 7),
    "wan_egress_l3": (15, 0, 0, 7),
    "dae0peer_ingress": (0, 0, 0, 0),
    "dae0_ingress": (11, 1, 0, 6),
}


def cyclic_control_flow(code: bytes) -> tuple[int, int]:
    """Return cyclic SCC count and sum of their internal E - V + 1 ranks."""
    if not code or len(code) % 8:
        raise ValueError("empty or truncated BPF function")
    instructions = {}
    slot = 0
    while slot < len(code) // 8:
        instruction = struct.unpack_from("<BBhi", code, slot * 8)
        instructions[slot] = instruction
        width = 2 if instruction[0] == 0x18 else 1
        if (slot + width) * 8 > len(code):
            raise ValueError("truncated LD_IMM64")
        slot += width

    edges = {}
    for slot, (opcode, _, offset, immediate) in instructions.items():
        instruction_class, operation = opcode & 7, opcode & 0xF0
        if instruction_class in (5, 6) and operation == 0x90:
            successors = set()
        elif instruction_class in (5, 6) and operation not in (0x80, 0x90):
            distance = immediate if opcode == 0x06 else offset
            successors = {slot + 1 + distance}
            if operation != 0:
                successors.add(slot + 1)
        else:
            successors = {slot + (2 if opcode == 0x18 else 1)}
        if not successors.issubset(instructions):
            raise ValueError(f"invalid BPF successor from instruction {slot}")
        edges[slot] = successors

    # Iterative Kosaraju: WAN functions exceed Python's recursion limit.
    visited, order = set(), []
    for node in edges:
        pending = [(node, False)]
        while pending:
            current, finished = pending.pop()
            if finished:
                order.append(current)
            elif current not in visited:
                visited.add(current)
                pending.append((current, True))
                pending.extend((target, False) for target in edges[current] if target not in visited)
    reverse = {node: set() for node in edges}
    for node, successors in edges.items():
        for target in successors:
            reverse[target].add(node)
    remaining = set(edges)
    components, rank = 0, 0
    for node in reversed(order):
        if node not in remaining:
            continue
        component, pending = set(), [node]
        while pending:
            current = pending.pop()
            if current not in remaining:
                continue
            remaining.remove(current)
            component.add(current)
            pending.extend(reverse[current])
        if len(component) > 1 or node in edges[node]:
            components += 1
            rank += sum(len(edges[member] & component) for member in component) - len(component) + 1
    return components, rank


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
            opcode, _, jump_offset, immediate = struct.unpack_from(
                "<BBhi", self.data, section.offset + offset
            )
            instruction_class = opcode & 0x07
            operation = opcode & 0xF0
            if opcode == 0x06:
                jump_offset = immediate
            if (
                instruction_class in (0x05, 0x06)
                and operation not in (0x80, 0x90)
                and jump_offset < 0
            ):
                offsets.append(offset - function.value)
        return offsets

    def btf_functions(self) -> tuple[dict[str, list[tuple[int, int]]], bytes]:
        sections = [section for section in self.sections if section.name == ".BTF"]
        if len(sections) != 1:
            raise ValueError(f"expected one .BTF section, found {len(sections)}")
        data = self.slice(sections[0])
        if len(data) < 24:
            raise ValueError("truncated BTF header")
        magic, version, flags, header_length, type_offset, type_length, string_offset, string_length = (
            struct.unpack_from("<HBBIIIII", data)
        )
        if magic != 0xEB9F or version != 1 or flags != 0 or header_length < 24:
            raise ValueError("unsupported BTF header")
        types_start = header_length + type_offset
        types_end = types_start + type_length
        strings_start = header_length + string_offset
        strings_end = strings_start + string_length
        if types_end > len(data) or strings_end > len(data):
            raise ValueError("BTF type or string data extends beyond the section")
        strings = data[strings_start:strings_end]

        functions: dict[str, list[tuple[int, int]]] = defaultdict(list)
        offset = types_start
        type_id = 1
        while offset < types_end:
            if offset + 12 > types_end:
                raise ValueError("truncated BTF type")
            name_offset, info, _ = struct.unpack_from("<III", data, offset)
            offset += 12
            kind = (info >> 24) & 0x1F
            value_count = info & 0xFFFF
            extra_size = {
                1: 4,
                2: 0,
                3: 12,
                4: value_count * 12,
                5: value_count * 12,
                6: value_count * 8,
                7: 0,
                8: 0,
                9: 0,
                10: 0,
                11: 0,
                12: 0,
                13: value_count * 8,
                14: 4,
                15: value_count * 12,
                16: 0,
                17: 4,
                18: 0,
                19: value_count * 12,
            }.get(kind)
            if extra_size is None:
                raise ValueError(f"unsupported BTF kind {kind}")
            if offset + extra_size > types_end:
                raise ValueError("truncated BTF type payload")
            if kind == 12:
                functions[c_string(strings, name_offset)].append((type_id, value_count))
            offset += extra_size
            type_id += 1
        if offset != types_end:
            raise ValueError("BTF type data has a trailing partial record")
        return functions, strings

    def btf_ext_func_info(self, btf_strings: bytes) -> dict[str, list[tuple[int, int]]]:
        sections = [section for section in self.sections if section.name == ".BTF.ext"]
        if len(sections) != 1:
            raise ValueError(f"expected one .BTF.ext section, found {len(sections)}")
        data = self.slice(sections[0])
        if len(data) < 24:
            raise ValueError("truncated BTF.ext header")
        magic, version, flags, header_length, func_offset, func_length, _, _ = (
            struct.unpack_from("<HBBIIIII", data)
        )
        if magic != 0xEB9F or version != 1 or flags != 0 or header_length < 24:
            raise ValueError("unsupported BTF.ext header")
        func_start = header_length + func_offset
        func_end = func_start + func_length
        if func_end > len(data) or func_start + 4 > func_end:
            raise ValueError("BTF.ext func-info extends beyond the section")
        record_size = struct.unpack_from("<I", data, func_start)[0]
        if record_size < 8:
            raise ValueError(f"unsupported BTF.ext func-info record size {record_size}")

        func_info: dict[str, list[tuple[int, int]]] = defaultdict(list)
        offset = func_start + 4
        while offset < func_end:
            if offset + 8 > func_end:
                raise ValueError("truncated BTF.ext func-info section header")
            section_name_offset, record_count = struct.unpack_from("<II", data, offset)
            offset += 8
            records_end = offset + record_count * record_size
            if records_end > func_end:
                raise ValueError("truncated BTF.ext func-info records")
            section_name = c_string(btf_strings, section_name_offset)
            for record_offset in range(offset, records_end, record_size):
                instruction_offset, type_id = struct.unpack_from("<II", data, record_offset)
                func_info[section_name].append((instruction_offset, type_id))
            offset = records_end
        if offset != func_end:
            raise ValueError("BTF.ext func-info has a trailing partial record")
        return func_info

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
    cyclic_functions = {}
    for function in functions:
        section = elf.sections[function.section_index]
        code = elf.slice(section)[function.value : function.value + function.size]
        if len(code) != function.size:
            raise ValueError(f"{symbol_label(elf, function)} exceeds its section")
        components, rank = cyclic_control_flow(code)
        if components:
            cyclic_functions[symbol_label(elf, function)] = {"components": components, "rank": rank}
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
        "cyclic_components": sum(item["components"] for item in cyclic_functions.values()),
        "cycle_rank": sum(item["rank"] for item in cyclic_functions.values()),
        "cyclic_functions": cyclic_functions,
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
        "| TC program | own insns | reachable static insns | functions (local/global) | backward jumps | cyclic SCCs | cycle rank | memset | memcpy | memmove |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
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
            f"{item['backward_jumps']} | {item['cyclic_components']} | {item['cycle_rank']} | "
            f"{calls['memset']} | {calls['memcpy']} | {calls['memmove']} |"
        )
    lines.append("")
    return "\n".join(lines)


def shape_errors(programs: dict[str, dict[str, object]]) -> list[str]:
    if set(programs) != set(TC_PROGRAMS):
        raise ValueError("missing or unexpected TC program selection")
    exceeded = []
    for name, item in programs.items():
        calls = item["libc_calls"]
        actual = (item["cycle_rank"], calls["memset"], calls["memcpy"], calls["memmove"])
        ceiling = OBJECT_SHAPE_CEILINGS[name]
        for label, value, maximum in zip(
            ("cycle rank", "memset", "memcpy", "memmove"), actual, ceiling
        ):
            if value > maximum:
                exceeded.append(f"{name}: {label} {value} exceeds baseline {maximum}")
    return exceeded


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
        "schema": 3,
        "sha256": hashlib.sha256(elf.data).hexdigest(),
        "size_bytes": len(elf.data),
        "programs": {
            name: program_report(elf, edges, roots_by_name[name][0]) for name in TC_PROGRAMS
        },
    }

    btf_functions, btf_strings = elf.btf_functions()
    btf_ext_func_info = elf.btf_ext_func_info(btf_strings)
    global_subprogram_errors = []
    global_symbols: dict[str, Symbol] = {}
    for name in LAN_GLOBAL_SUBPROGRAMS + WAN_GLOBAL_SUBPROGRAMS:
        symbols = [
            symbol
            for functions in elf.functions_by_section.values()
            for symbol in functions
            if symbol.name == name
        ]
        if len(symbols) != 1:
            global_subprogram_errors.append(
                f"expected exactly one {name} ELF function, found {len(symbols)}"
            )
            continue
        symbol = symbols[0]
        global_symbols[name] = symbol
        if symbol.binding != 1:
            global_subprogram_errors.append(
                f"{name}: ELF binding {symbol.binding} is not STB_GLOBAL"
            )
        btf_records = btf_functions.get(name, [])
        if len(btf_records) != 1 or btf_records[0][1] != 1:
            global_subprogram_errors.append(
                f"{name}: expected one BTF FUNC_GLOBAL record, got "
                f"{btf_records}"
            )
        else:
            section_name = elf.sections[symbol.section_index].name
            offset_records = [
                type_id
                for instruction_offset, type_id in btf_ext_func_info.get(section_name, [])
                if instruction_offset == symbol.value
            ]
            if offset_records != [btf_records[0][0]]:
                global_subprogram_errors.append(
                    f"{name}: {section_name}+0x{symbol.value:x} BTF.ext func-info "
                    f"references {offset_records}, expected [{btf_records[0][0]}]"
                )

    for roots, names in GLOBAL_FAMILIES:
        if not all(name in global_symbols for name in names):
            continue
        siblings = {name: global_symbols[name] for name in names}
        sibling_indices = {symbol.index for symbol in siblings.values()}
        for root_name in roots:
            root = roots_by_name[root_name][0]
            missing = [
                name
                for name, symbol in siblings.items()
                if symbol.index not in edges.get(root.index, ())
            ]
            if missing:
                global_subprogram_errors.append(
                    f"{root_name}: global siblings are not direct callees: {missing}"
                )
        for caller_name, caller in siblings.items():
            reachable: set[int] = set()
            pending = list(edges.get(caller.index, ()))
            while pending:
                callee = pending.pop()
                if callee in reachable:
                    continue
                reachable.add(callee)
                pending.extend(edges.get(callee, ()))
            nested = sorted(
                symbol_label(elf, elf.symbols[callee])
                for callee in reachable
                if callee in sibling_indices and callee != caller.index
            )
            if nested:
                global_subprogram_errors.append(
                    f"{caller_name}: reaches sibling frames through its call graph: {nested}"
                )
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.markdown.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    markdown = render_markdown(report)
    args.markdown.write_text(markdown, encoding="utf-8")
    print(markdown, end="")

    if global_subprogram_errors:
        raise SystemExit(
            "TC global subprogram contract failed:\n"
            + "\n".join(global_subprogram_errors)
        )
    forbidden = []
    for name, item in report["programs"].items():
        forbidden.extend(f"{name}: {function}" for function in item["forbidden_functions"])
    if forbidden:
        raise SystemExit(
            "volatile zero helper remained reachable instead of being fully inlined:\n"
            + "\n".join(forbidden)
        )
    exceeded = shape_errors(report["programs"])
    if exceeded:
        raise SystemExit("eBPF object shape regressed:\n" + "\n".join(exceeded))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, struct.error) as error:
        print(f"cannot inspect eBPF object: {error}", file=sys.stderr)
        raise SystemExit(2) from error
