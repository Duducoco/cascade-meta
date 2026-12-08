# Copyright 2023 Flavien Solt, ETH Zurich.
# Licensed under the General Public License, Version 3.0, see LICENSE for details.
# SPDX-License-Identifier: GPL-3.0-only

"""Emit canonical RISC-V assembly (.S) from Cascade FuzzerState or saved ELFs."""

from __future__ import annotations

import os
import random
import struct
from pathlib import Path

from cascade.cfinstructionclasses import (
    BranchInstruction,
    CSRImmInstruction,
    CSRRegInstruction,
    EPCWriterInstruction,
    EcallEbreakInstruction,
    Float2Instruction,
    Float3Instruction,
    Float3NoRmInstruction,
    Float4Instruction,
    FloatIntRd1Instruction,
    FloatIntRd2Instruction,
    FloatIntRs1Instruction,
    FloatLoadInstruction,
    FloatStoreInstruction,
    FloatToIntInstruction,
    GenericCSRWriterInstruction,
    ImmRdInstruction,
    IntLoadInstruction,
    IntStoreInstruction,
    IntToFloatInstruction,
    JALInstruction,
    JALRInstruction,
    MisalignedMemInstruction,
    PlaceholderConsumerInstr,
    PlaceholderPreConsumerInstr,
    PlaceholderProducerInstr0,
    PlaceholderProducerInstr1,
    PrivilegeDescentInstruction,
    R12DInstruction,
    RawDataWord,
    RegImmInstruction,
    SimpleExceptionEncapsulator,
    SimpleIllegalInstruction,
    SpecialInstruction,
    TvecWriterInstruction,
)
from cascade.genelf import _emit_slot_bytecode
from common.designcfgs import get_design_boot_addr, get_design_march_flags
from params.fuzzparams import RDEP_MASK_REGISTER_ID, RELOCATOR_REGISTER_ID
from params.runparams import DO_ASSERT, PATH_TO_TMP
from rv.asmutil import li_into_reg, to_unsigned
from rv.csrids import CSR_IDS
from rv.rvc import try_pack_compressed_with_nop

_RM_NAMES = {
    0: "rne",
    1: "rtz",
    2: "rdn",
    3: "rup",
    4: "rmm",
    7: "dyn",
}

_BRANCH_FUNCT3 = {
    0: "beq",
    1: "bne",
    4: "blt",
    5: "bge",
    6: "bltu",
    7: "bgeu",
}

_CSR_NAMES = {
    int(CSR_IDS.FFLAGS): "fflags",
    int(CSR_IDS.FRM): "frm",
    int(CSR_IDS.FCSR): "fcsr",
    int(CSR_IDS.CYCLE): "cycle",
    int(CSR_IDS.TIME): "time",
    int(CSR_IDS.INSTRET): "instret",
    int(CSR_IDS.SSTATUS): "sstatus",
    int(CSR_IDS.SEDELEG): "sedeleg",
    int(CSR_IDS.SIDELEG): "sideleg",
    int(CSR_IDS.SIE): "sie",
    int(CSR_IDS.STVEC): "stvec",
    int(CSR_IDS.SCOUNTEREN): "scounteren",
    int(CSR_IDS.SSCRATCH): "sscratch",
    int(CSR_IDS.SEPC): "sepc",
    int(CSR_IDS.SCAUSE): "scause",
    int(CSR_IDS.STVAL): "stval",
    int(CSR_IDS.SIP): "sip",
    int(CSR_IDS.SATP): "satp",
    int(CSR_IDS.MVENDORID): "mvendorid",
    int(CSR_IDS.MARCHID): "marchid",
    int(CSR_IDS.MIMPID): "mimpid",
    int(CSR_IDS.MHARTID): "mhartid",
    int(CSR_IDS.MSTATUS): "mstatus",
    int(CSR_IDS.MISA): "misa",
    int(CSR_IDS.MEDELEG): "medeleg",
    int(CSR_IDS.MIDELEG): "mideleg",
    int(CSR_IDS.MIE): "mie",
    int(CSR_IDS.MTVEC): "mtvec",
    int(CSR_IDS.MCOUNTEREN): "mcounteren",
    int(CSR_IDS.MSCRATCH): "mscratch",
    int(CSR_IDS.MEPC): "mepc",
    int(CSR_IDS.MCAUSE): "mcause",
    int(CSR_IDS.MTVAL): "mtval",
    int(CSR_IDS.MIP): "mip",
    int(CSR_IDS.MCYCLE): "mcycle",
    int(CSR_IDS.MINSTRET): "minstret",
}
for _idx in range(16):
    _CSR_NAMES[0x3A0 + _idx] = f"pmpcfg{_idx}"
for _idx in range(64):
    _CSR_NAMES[0x3B0 + _idx] = f"pmpaddr{_idx}"


def _csr_name(csr_id: int) -> str:
    return _CSR_NAMES.get(int(csr_id), f"{int(csr_id):#x}")


def _rm_name(rm: int) -> str:
    if rm not in _RM_NAMES:
        raise ValueError(f"Unsupported FP rounding mode: {rm}")
    return _RM_NAMES[rm]


def _target_expr(pc: int, imm: int, labels: dict[int, str]) -> str:
    target = pc + imm
    if target in labels:
        return labels[target]
    if imm == 0:
        return "."
    if imm > 0:
        return f". + {imm}"
    return f". - {-imm}"


def _arch_string(design_name: str, is_64bit: bool) -> str:
    flags = get_design_march_flags(design_name)
    for token in flags.split():
        if token.startswith("-march="):
            arch = token.split("=", 1)[1]
            break
    else:
        arch = "rv64imfdc" if is_64bit else "rv32im"
    parts = arch.split("_")
    base = parts[0]
    exts = set(parts[1:])
    for needed in ("zicsr", "zifencei"):
        if needed not in exts:
            parts.append(needed)
    return "_".join(parts)


def _format_compressed(instr, pc: int, labels: dict[int, str]) -> list[str] | None:
    """Return compressed instruction + c.nop lines if RVC packing applies."""
    if not getattr(instr, "iscompressed", False):
        return None
    if try_pack_compressed_with_nop(instr) is None:
        return None

    if isinstance(instr, R12DInstruction):
        s, rd, rs1, rs2 = instr.instr_str, instr.rd, instr.rs1, instr.rs2
        if s == "add":
            if rs1 == rd and rd != 0 and rs2 != 0:
                return [f"c.add x{rd}, x{rs2}", "c.nop"]
            if rs1 == 0 and rd != 0 and rs2 != 0:
                return [f"c.mv x{rd}, x{rs2}", "c.nop"]
        if s in ("sub", "and", "or", "xor", "addw", "subw"):
            return [f"c.{s} x{rd}, x{rs2}", "c.nop"]
    elif isinstance(instr, ImmRdInstruction):
        if instr.instr_str == "lui":
            imm20 = instr.imm & 0xFFFFF
            return [f"c.lui x{instr.rd}, {imm20:#x}", "c.nop"]
    elif isinstance(instr, RegImmInstruction):
        s, rd, rs1, imm = instr.instr_str, instr.rd, instr.rs1, instr.imm
        if s == "addi":
            if rs1 == 0 and rd != 0:
                return [f"c.li x{rd}, {imm}", "c.nop"]
            if rd == 2 and rs1 == 2 and imm != 0 and (imm & 0xF) == 0:
                return [f"c.addi16sp x2, {imm}", "c.nop"]
            if 8 <= rd <= 15 and rs1 == 2 and imm != 0 and (imm & 0x3) == 0:
                return [f"c.addi4spn x{rd}, x2, {imm}", "c.nop"]
            return [f"c.addi x{rd}, {imm}", "c.nop"]
        if s == "addiw":
            return [f"c.addiw x{rd}, {imm}", "c.nop"]
        if s == "slli":
            return [f"c.slli x{rd}, {imm}", "c.nop"]
        if s == "srli":
            return [f"c.srli x{rd}, {imm}", "c.nop"]
        if s == "srai":
            return [f"c.srai x{rd}, {imm & 0x3F}", "c.nop"]
        if s == "andi":
            return [f"c.andi x{rd}, {imm}", "c.nop"]
    elif isinstance(instr, BranchInstruction):
        mnem = "c.beqz" if instr.instr_str == "beq" else "c.bnez"
        return [f"{mnem} x{instr.rs1}, {_target_expr(pc, instr.imm, labels)}", "c.nop"]
    elif isinstance(instr, JALInstruction):
        return [f"c.j {_target_expr(pc, instr.imm, labels)}", "c.nop"]
    elif isinstance(instr, JALRInstruction):
        return [f"c.jr x{instr.rs1}", "c.nop"]
    elif isinstance(instr, IntLoadInstruction):
        s, rd, rs1, imm = instr.instr_str, instr.rd, instr.rs1, instr.imm
        if rs1 == 2:
            return [f"c.{s}sp x{rd}, {imm}(x2)", "c.nop"]
        return [f"c.{s} x{rd}, {imm}(x{rs1})", "c.nop"]
    elif isinstance(instr, IntStoreInstruction):
        s, rs1, rs2, imm = instr.instr_str, instr.rs1, instr.rs2, instr.imm
        if rs1 == 2:
            return [f"c.{s}sp x{rs2}, {imm}(x2)", "c.nop"]
        return [f"c.{s} x{rs2}, {imm}(x{rs1})", "c.nop"]
    elif isinstance(instr, FloatLoadInstruction):
        s, frd, rs1, imm = instr.instr_str, instr.frd, instr.rs1, instr.imm
        if rs1 == 2:
            return [f"c.{s}sp f{frd}, {imm}(x2)", "c.nop"]
        return [f"c.{s} f{frd}, {imm}(x{rs1})", "c.nop"]
    elif isinstance(instr, FloatStoreInstruction):
        s, rs1, frs2, imm = instr.instr_str, instr.rs1, instr.frs2, instr.imm
        if rs1 == 2:
            return [f"c.{s}sp f{frs2}, {imm}(x2)", "c.nop"]
        return [f"c.{s} f{frs2}, {imm}(x{rs1})", "c.nop"]
    return None


def format_instruction(instr, pc: int = 0, labels: dict[int, str] | None = None, *, is_spike_resolution: bool = False) -> tuple[bool, list[str]]:
    """Format one Cascade instruction object into (is_compressed, asm_lines)."""
    labels = labels or {}

    if isinstance(instr, SimpleExceptionEncapsulator):
        return format_instruction(instr.instr, pc, labels, is_spike_resolution=is_spike_resolution)
    if isinstance(instr, MisalignedMemInstruction):
        return format_instruction(instr.meminstr, pc, labels, is_spike_resolution=is_spike_resolution)
    if isinstance(instr, (TvecWriterInstruction, EPCWriterInstruction, GenericCSRWriterInstruction)):
        return format_instruction(instr.csr_instr, pc, labels, is_spike_resolution=is_spike_resolution)

    if not is_spike_resolution:
        compressed = _format_compressed(instr, pc, labels)
        if compressed is not None:
            return True, compressed

    if isinstance(instr, R12DInstruction):
        return False, [f"{instr.instr_str} x{instr.rd}, x{instr.rs1}, x{instr.rs2}"]
    if isinstance(instr, ImmRdInstruction):
        return False, [f"{instr.instr_str} x{instr.rd}, {instr.imm & 0xFFFFF:#x}"]
    if isinstance(instr, RegImmInstruction):
        return False, [f"{instr.instr_str} x{instr.rd}, x{instr.rs1}, {instr.imm}"]
    if isinstance(instr, BranchInstruction):
        if is_spike_resolution:
            if instr.plan_taken:
                return False, [f"jal x0, {_target_expr(pc, instr.imm, labels)}"]
            return False, ["addi x0, x0, 0"]
        return False, [f"{instr.instr_str} x{instr.rs1}, x{instr.rs2}, {_target_expr(pc, instr.imm, labels)}"]
    if isinstance(instr, JALInstruction):
        return False, [f"jal x{instr.rd}, {_target_expr(pc, instr.imm, labels)}"]
    if isinstance(instr, JALRInstruction):
        return False, [f"jalr x{instr.rd}, x{instr.rs1}, {instr.imm}"]
    if isinstance(instr, SpecialInstruction):
        if instr.instr_str == "fence":
            return False, ["fence iorw, iorw"]
        return False, ["fence.i"]
    if isinstance(instr, EcallEbreakInstruction):
        return False, [instr.instr_str]
    if isinstance(instr, IntLoadInstruction):
        return False, [f"{instr.instr_str} x{instr.rd}, {instr.imm}(x{instr.rs1})"]
    if isinstance(instr, IntStoreInstruction):
        return False, [f"{instr.instr_str} x{instr.rs2}, {instr.imm}(x{instr.rs1})"]
    if isinstance(instr, FloatLoadInstruction):
        return False, [f"{instr.instr_str} f{instr.frd}, {instr.imm}(x{instr.rs1})"]
    if isinstance(instr, FloatStoreInstruction):
        return False, [f"{instr.instr_str} f{instr.frs2}, {instr.imm}(x{instr.rs1})"]
    if isinstance(instr, FloatToIntInstruction):
        return False, [f"{instr.instr_str} x{instr.rd}, f{instr.frs1}, {_rm_name(instr.rm)}"]
    if isinstance(instr, IntToFloatInstruction):
        if instr.instr_str in ("fcvt.d.w", "fcvt.d.wu"):
            return False, [f"{instr.instr_str} f{instr.frd}, x{instr.rs1}"]
        return False, [f"{instr.instr_str} f{instr.frd}, x{instr.rs1}, {_rm_name(instr.rm)}"]
    if isinstance(instr, Float4Instruction):
        return False, [f"{instr.instr_str} f{instr.frd}, f{instr.frs1}, f{instr.frs2}, f{instr.frs3}, {_rm_name(instr.rm)}"]
    if isinstance(instr, Float3Instruction):
        return False, [f"{instr.instr_str} f{instr.frd}, f{instr.frs1}, f{instr.frs2}, {_rm_name(instr.rm)}"]
    if isinstance(instr, Float3NoRmInstruction):
        return False, [f"{instr.instr_str} f{instr.frd}, f{instr.frs1}, f{instr.frs2}"]
    if isinstance(instr, Float2Instruction):
        if instr.instr_str == "fcvt.d.s":
            return False, [f"{instr.instr_str} f{instr.frd}, f{instr.frs1}"]
        return False, [f"{instr.instr_str} f{instr.frd}, f{instr.frs1}, {_rm_name(instr.rm)}"]
    if isinstance(instr, FloatIntRd2Instruction):
        return False, [f"{instr.instr_str} x{instr.rd}, f{instr.frs1}, f{instr.frs2}"]
    if isinstance(instr, FloatIntRd1Instruction):
        return False, [f"{instr.instr_str} x{instr.rd}, f{instr.frs1}"]
    if isinstance(instr, FloatIntRs1Instruction):
        return False, [f"{instr.instr_str} f{instr.frd}, x{instr.rs1}"]
    if isinstance(instr, CSRRegInstruction):
        return False, [f"{instr.instr_str} x{instr.rd}, {_csr_name(instr.csr_id)}, x{instr.rs1}"]
    if isinstance(instr, CSRImmInstruction):
        return False, [f"{instr.instr_str} x{instr.rd}, {_csr_name(instr.csr_id)}, {instr.uimm}"]
    if isinstance(instr, PlaceholderProducerInstr0):
        offset = instr.spike_resolution_offset if is_spike_resolution else instr.rtl_offset
        if offset is None:
            raise ValueError("PlaceholderProducerInstr0 has unresolved offset")
        upper = li_into_reg(to_unsigned(offset, instr.is_design_64bit), False)[0]
        return False, [f"lui x{instr.rd}, {upper & 0xFFFFF:#x}"]
    if isinstance(instr, PlaceholderProducerInstr1):
        offset = instr.spike_resolution_offset if is_spike_resolution else instr.rtl_offset
        if offset is None:
            raise ValueError("PlaceholderProducerInstr1 has unresolved offset")
        lower = li_into_reg(to_unsigned(offset, instr.is_design_64bit), False)[1]
        return False, [f"addi x{instr.rd}, x{instr.rd}, {lower}"]
    if isinstance(instr, PlaceholderPreConsumerInstr):
        return False, [f"and x{instr.rdep}, x{instr.rdep}, x{RDEP_MASK_REGISTER_ID}"]
    if isinstance(instr, PlaceholderConsumerInstr):
        rhs = RELOCATOR_REGISTER_ID if is_spike_resolution else instr.rdep
        return False, [f"xor x{instr.rd}, x{rhs}, x{instr.rprod}"]
    if isinstance(instr, SimpleIllegalInstruction):
        return False, [".word 0x00000000"]
    if isinstance(instr, PrivilegeDescentInstruction):
        return False, ["mret" if instr.is_mret else "sret"]
    if isinstance(instr, RawDataWord):
        return False, [f".word {instr.wordval:#010x}"]
    raise TypeError(f"Unsupported Cascade instruction class: {type(instr).__name__}")


def _collect_blocks(fuzzerstate, is_spike_resolution: bool):
    from cascade.finalblock import finalblock_spike_resolution

    blocks = []
    for bb_id, (bb_addr, bb_instrs) in enumerate(zip(fuzzerstate.bb_start_addr_seq, fuzzerstate.instr_objs_seq)):
        blocks.append((bb_addr, f".L_bb_{bb_id}", bb_instrs))
    if fuzzerstate.ctxsv_bb:
        blocks.append((fuzzerstate.ctxsv_bb_base_addr, ".L_ctxsv_bb", fuzzerstate.ctxsv_bb))
    final_block = finalblock_spike_resolution() if is_spike_resolution else fuzzerstate.final_bb
    blocks.append((fuzzerstate.final_bb_base_addr, ".L_final_bb", final_block))
    blocks.sort(key=lambda item: item[0])
    return blocks


def render_asm_from_bbs(fuzzerstate, is_spike_resolution: bool, start_addr: int) -> str:
    """Render canonical RISC-V assembly text for a resolved Cascade FuzzerState."""
    if DO_ASSERT:
        assert len(fuzzerstate.instr_objs_seq) == len(fuzzerstate.bb_start_addr_seq)

    blocks = _collect_blocks(fuzzerstate, is_spike_resolution)
    valid_pcs: dict[int, str] = {}
    for offset, block_label, instrs in blocks:
        for idx, _ in enumerate(instrs):
            pc = start_addr + offset + 4 * idx
            valid_pcs[pc] = block_label if idx == 0 else f".L_{pc:x}"

    # Collect which interior instruction PCs are actually targeted by branches/jumps.
    referenced_pcs: set[int] = {start_addr + offset for offset, _, _ in blocks}
    for offset, _, instrs in blocks:
        for idx, instr in enumerate(instrs):
            unwrapped = instr.instr if isinstance(instr, SimpleExceptionEncapsulator) else instr
            if isinstance(unwrapped, (BranchInstruction, JALInstruction)):
                pc = start_addr + offset + 4 * idx
                target = pc + unwrapped.imm
                if target in valid_pcs:
                    referenced_pcs.add(target)

    labels = {pc: valid_pcs[pc] for pc in referenced_pcs}
    entry_offset = fuzzerstate.bb_start_addr_seq[0]
    arch = _arch_string(fuzzerstate.design_name, fuzzerstate.is_design_64bit)

    lines = [
        f'.attribute arch, "{arch}"',
        '.section .text.init,"ax",@progbits',
        ".option norvc",
        ".globl _start",
    ]

    cursor = 0
    for offset, block_label, instrs in blocks:
        if offset != cursor:
            lines.append(f".org {offset:#x}")
            cursor = offset
        if offset == entry_offset:
            lines.append("_start:")
        lines.append(f"{block_label}:")
        for idx, instr in enumerate(instrs):
            pc = start_addr + offset + 4 * idx
            if idx > 0 and pc in labels:
                lines.append(f"{labels[pc]}:")
            is_rvc, asm_lines = format_instruction(instr, pc, labels, is_spike_resolution=is_spike_resolution)
            if is_rvc:
                lines.append("    .option push")
                lines.append("    .option rvc")
                for line in asm_lines:
                    lines.append(f"    {line}")
                lines.append("    .option pop")
            else:
                for line in asm_lines:
                    lines.append(f"    {line}")
            cursor += 4

    # Emit non-executable data regions so PreCov ignores data while preserving full provenance.
    if fuzzerstate.initial_reg_data_content or fuzzerstate.random_block_content4by4bytes:
        lines.append('.section .data,"aw",@progbits')
    if fuzzerstate.initial_reg_data_content:
        lines.append(f"# initial_reg_data @ {start_addr + fuzzerstate.initial_reg_data_addr:#x}")
        lines.append(".balign 8")
        lines.append("initial_reg_data:")
        for word64 in fuzzerstate.initial_reg_data_content:
            lines.append(f"    .dword {word64:#018x}")
    if fuzzerstate.random_block_content4by4bytes:
        lines.append(f"# random_data_block @ {start_addr + fuzzerstate.random_data_block_start_addr:#x}")
        lines.append(".balign 4")
        lines.append("random_data_block:")
        for idx in range(0, len(fuzzerstate.random_block_content4by4bytes), 8):
            chunk = ", ".join(f"{word32:#010x}" for word32 in fuzzerstate.random_block_content4by4bytes[idx:idx + 8])
            lines.append(f"    .word {chunk}")

    return "\n".join(lines) + "\n"


def gen_asm_from_bbs(fuzzerstate, is_spike_resolution: bool, prefixname: str, test_identifier: str, start_addr: int,
                     destination_path: str | Path | None = None) -> str:
    """Write canonical RISC-V assembly (.S) for a Cascade FuzzerState."""
    asm_path = Path(destination_path) if destination_path is not None else Path(PATH_TO_TMP) / f"{prefixname}{test_identifier}.S"
    asm_text = render_asm_from_bbs(fuzzerstate, is_spike_resolution, start_addr)
    asm_path.parent.mkdir(parents=True, exist_ok=True)
    asm_path.write_text(asm_text, encoding="utf-8")
    return str(asm_path)


def _load_single_pt_load(elf_path: Path) -> tuple[int, bytes]:
    image = elf_path.read_bytes()
    if len(image) < 16 or image[:4] != b"\x7fELF" or image[5] != 1:
        raise ValueError(f"Expected a little-endian ELF: {elf_path}")
    if image[4] == 1:
        header = struct.Struct("<16sHHIIIIIHHHHHH")
        program = struct.Struct("<IIIIIIII")
    elif image[4] == 2:
        header = struct.Struct("<16sHHIQQQIHHHHHH")
        program = struct.Struct("<IIQQQQQQ")
    else:
        raise ValueError(f"Unsupported ELF class: {elf_path}")
    (_, _, _, _, _, table, _, _, _, stride, count, *_) = header.unpack_from(image)
    for index in range(count):
        fields = program.unpack_from(image, table + stride * index)
        if fields[0] != 1:
            continue
        if image[4] == 1:
            _, offset, _, address, file_size, memory_size, _, _ = fields
        else:
            _, _, offset, _, address, file_size, memory_size, _ = fields
        return address, image[offset:offset + file_size].ljust(memory_size, b"\0")
    raise ValueError(f"No PT_LOAD segment in {elf_path}")


def rehydrate_fuzzerstate_from_elf(memsize: int, design_name: str, randseed: int, nmax_bbs: int,
                                   authorize_privileges: bool, elf_path: str | Path, *,
                                   max_num_instructions: int | None = None,
                                   no_dependency_bias: bool = False):
    """Reconstruct a post-spike-resolution FuzzerState from (seed, ELF) without running Spike."""
    from cascade.basicblock import gen_basicblocks
    from cascade.fuzzerstate import FuzzerState

    elf_path = Path(elf_path)
    base_addr, payload = _load_single_pt_load(elf_path)
    if len(payload) != memsize:
        raise ValueError(f"Expected {memsize}-byte payload in {elf_path}, got {len(payload)}")

    random.seed(randseed)
    fuzzerstate = FuzzerState(
        get_design_boot_addr(design_name),
        design_name,
        memsize,
        randseed,
        nmax_bbs,
        authorize_privileges,
        max_num_instructions,
        no_dependency_bias,
    )
    gen_basicblocks(fuzzerstate)

    # Track producer0/producer1 pairs by producer_id to recover rtl_offset cleanly.
    producer0_uimm: dict[int, int] = {}
    producer1_objs: dict[int, list[PlaceholderProducerInstr1]] = {}
    producer0_objs: dict[int, list[PlaceholderProducerInstr0]] = {}

    for bb_start, bb_instrs in zip(fuzzerstate.bb_start_addr_seq, fuzzerstate.instr_objs_seq):
        for idx, instr in enumerate(bb_instrs):
            offset = bb_start + 4 * idx
            word = int.from_bytes(payload[offset:offset + 4], "little")
            if isinstance(instr, BranchInstruction):
                if (word & 0x3) == 0x3:
                    funct3 = (word >> 12) & 0x7
                    if funct3 not in _BRANCH_FUNCT3:
                        raise ValueError(f"Unexpected branch funct3={funct3} at {offset:#x} in {elf_path}")
                    instr.instr_str = _BRANCH_FUNCT3[funct3]
                elif (word & 0x3) == 0x1 and (word >> 16) == 0x0001:
                    funct3 = (word >> 13) & 0x7
                    if funct3 == 6:
                        instr.instr_str = "beq"
                    elif funct3 == 7:
                        instr.instr_str = "bne"
                    else:
                        raise ValueError(f"Unexpected compressed branch funct3={funct3} at {offset:#x} in {elf_path}")
                else:
                    raise ValueError(f"Unexpected branch encoding {word:#010x} at {offset:#x} in {elf_path}")
            elif isinstance(instr, PlaceholderProducerInstr0):
                producer0_uimm[instr.producer_id] = (word >> 12) & 0xFFFFF
                producer0_objs.setdefault(instr.producer_id, []).append(instr)
            elif isinstance(instr, PlaceholderProducerInstr1):
                imm12 = (word >> 20) & 0xFFF
                if imm12 >= 0x800:
                    imm12 -= 0x1000
                uimm20 = producer0_uimm.get(instr.producer_id)
                if uimm20 is None:
                    raise ValueError(f"Producer1 without Producer0 for id={instr.producer_id} in {elf_path}")
                rtl_offset = ((uimm20 << 12) + imm12) & 0xFFFFFFFF
                instr.rtl_offset = rtl_offset
                for prod0 in producer0_objs.get(instr.producer_id, ()):
                    prod0.rtl_offset = rtl_offset
                producer1_objs.setdefault(instr.producer_id, []).append(instr)

    # Handle any producer0 that never had a paired producer1 (defensive).
    for prod_id, prod0s in producer0_objs.items():
        for prod0 in prod0s:
            if prod0.rtl_offset is None:
                prod0.rtl_offset = (producer0_uimm[prod_id] << 12) & 0xFFFFFFFF

    # Byte-exact verification of the entire 64 KiB ELF image.
    covered = bytearray(memsize)
    for offset, _, instrs in _collect_blocks(fuzzerstate, is_spike_resolution=False):
        for idx, instr in enumerate(instrs):
            slot_off = offset + 4 * idx
            expected = _emit_slot_bytecode(instr, is_spike_resolution=False)
            actual = payload[slot_off:slot_off + 4]
            if actual != expected:
                raise ValueError(
                    f"Bytecode mismatch at {slot_off:#x} ({type(instr).__name__}) in {elf_path}: "
                    f"expected {expected.hex()}, got {actual.hex()}"
                )
            covered[slot_off:slot_off + 4] = b"\x01\x01\x01\x01"

    for idx, word64 in enumerate(fuzzerstate.initial_reg_data_content):
        slot_off = fuzzerstate.initial_reg_data_addr + 8 * idx
        expected = word64.to_bytes(8, "little")
        actual = payload[slot_off:slot_off + 8]
        if actual != expected:
            raise ValueError(f"Initial reg data mismatch at {slot_off:#x} in {elf_path}")
        covered[slot_off:slot_off + 8] = b"\x01" * 8

    for idx, word32 in enumerate(fuzzerstate.random_block_content4by4bytes):
        slot_off = fuzzerstate.random_data_block_start_addr + 4 * idx
        expected = word32.to_bytes(4, "little")
        actual = payload[slot_off:slot_off + 4]
        if actual != expected:
            raise ValueError(f"Random data mismatch at {slot_off:#x} in {elf_path}")
        covered[slot_off:slot_off + 4] = b"\x01\x01\x01\x01"

    for idx, (byte_val, is_cov) in enumerate(zip(payload, covered)):
        if byte_val != 0 and not is_cov:
            raise ValueError(f"Unexpected non-zero byte {byte_val:#04x} outside layout at {idx:#x} in {elf_path}")

    return fuzzerstate, base_addr
