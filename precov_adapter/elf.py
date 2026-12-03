import struct
from pathlib import Path


def load_segments(elf: Path) -> tuple[int, list[tuple[int, bytes]]]:
    image = elf.read_bytes()
    if len(image) < 16 or image[:4] != b"\x7fELF" or image[5] != 1:
        raise ValueError(f"Expected a little-endian ELF: {elf}")
    if image[4] == 1:
        header = struct.Struct("<16sHHIIIIIHHHHHH")
        program = struct.Struct("<IIIIIIII")
    elif image[4] == 2:
        header = struct.Struct("<16sHHIQQQIHHHHHH")
        program = struct.Struct("<IIQQQQQQ")
    else:
        raise ValueError(f"Unsupported ELF class: {elf}")
    if len(image) < header.size:
        raise ValueError(f"Truncated ELF header: {elf}")
    (_, kind, machine, _, entry, table, _, _, _, stride, count, *_) = header.unpack_from(image)
    if (kind != 2 or machine != 243 or stride < program.size or
            table + stride * count > len(image)):
        raise ValueError(f"Invalid RISC-V executable headers: {elf}")

    segments = []
    for index in range(count):
        fields = program.unpack_from(image, table + stride * index)
        if fields[0] != 1:
            continue
        if image[4] == 1:
            _, offset, _, address, file_size, memory_size, _, _ = fields
        else:
            _, _, offset, _, address, file_size, memory_size, _ = fields
        if file_size > memory_size or offset + file_size > len(image) or memory_size > 1 << 24:
            raise ValueError(f"Invalid or oversized PT_LOAD segment {index}: {elf}")
        segments.append((address, image[offset:offset + file_size].ljust(memory_size, b"\0")))
    if not any(address <= entry < address + len(data) for address, data in segments):
        raise ValueError(f"ELF entry {entry:#x} is outside the loadable image: {elf}")
    return entry, segments
