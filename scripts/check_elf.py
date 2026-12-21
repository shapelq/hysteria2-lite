#!/usr/bin/env python3
"""Multi-architecture ELF header, linking, and ABI audit for h2-lite binaries.

Backward-compatible usage (used by build.ps1):
    python check_elf.py <elf> <symfile>

Multi-arch usage (used by build_linux.sh and CI):
    python check_elf.py <elf> --expect-arch <armv7|aarch64|x86_64|mipsel> \
        --expect-link <dynamic|static> [--syms <symfile>]
"""
import argparse
import struct
import sys

EM_MIPS = 8
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183

ARCH_SPECS = {
    'armv7':   {'class': 1, 'data': 1, 'machine': EM_ARM,     'interp': '/lib/ld-musl-armhf.so.1', 'needed_req': ['libcrypto.so.1.1']},
    'aarch64': {'class': 2, 'data': 1, 'machine': EM_AARCH64, 'interp': '/lib/ld-musl-aarch64.so.1', 'needed_req': []},
    'x86_64':  {'class': 2, 'data': 1, 'machine': EM_X86_64,  'interp': '/lib/ld-musl-x86_64.so.1', 'needed_req': []},
    'mipsel':  {'class': 1, 'data': 1, 'machine': EM_MIPS,    'interp': '/lib/ld-musl-mipsel-sf.so.1', 'needed_req': []},
}

MACHINE_NAMES = {
    EM_MIPS: 'EM_MIPS',
    EM_ARM: 'EM_ARM',
    EM_X86_64: 'EM_X86_64',
    EM_AARCH64: 'EM_AARCH64',
}


def parse_elf(path):
    with open(path, 'rb') as f:
        d = f.read()
    if len(d) < 52 or d[:4] != b'\x7fELF':
        raise ValueError(f'{path}: not an ELF file')

    ei_class = d[4]  # 1=ELF32, 2=ELF64
    ei_data = d[5]   # 1=LE, 2=BE
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ValueError(f'{path}: unsupported ELF class={ei_class} data={ei_data}')

    endian = '<' if ei_data == 1 else '>'

    if ei_class == 1:
        e_type, e_machine, _, _, e_phoff, e_shoff, e_flags = struct.unpack_from(endian + 'HHIIIII', d, 16)
        _, e_phentsize, e_phnum, e_shentsize, e_shnum, _ = struct.unpack_from(endian + 'HHHHHH', d, 40)
        ph_fmt = endian + 'IIIIIIII'
        sh_fmt = endian + 'IIIIIIIIII'
        dyn_fmt = endian + 'Ii'
        dyn_step = 8
        sym_fmt = endian + 'IIIBBH'
        sym_step = 16
        interp = ''
        has_dynamic_phdr = False
        for i in range(e_phnum):
            p_type, p_offset, _, _, p_filesz, _, _, _ = struct.unpack_from(ph_fmt, d, e_phoff + i * e_phentsize)
            if p_type == 3:
                interp = d[p_offset:p_offset + p_filesz].rstrip(b'\x00').decode('utf-8', 'replace')
            elif p_type == 2:
                has_dynamic_phdr = True
        shs = [struct.unpack_from(sh_fmt, d, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        sh_type_idx, sh_off_idx, sh_size_idx, sh_link_idx = 1, 4, 5, 6
    else:
        e_type, e_machine, _, _, e_phoff, e_shoff, e_flags = struct.unpack_from(endian + 'HHIQQQI', d, 16)
        _, e_phentsize, e_phnum, e_shentsize, e_shnum, _ = struct.unpack_from(endian + 'HHHHHH', d, 52)
        ph_fmt = endian + 'IIQQQQQQ'
        sh_fmt = endian + 'IIQQQQIIQQ'
        dyn_fmt = endian + 'Qq'
        dyn_step = 16
        sym_fmt = endian + 'IBBHQQ'
        sym_step = 24
        interp = ''
        has_dynamic_phdr = False
        for i in range(e_phnum):
            p_type, _, p_offset, _, _, p_filesz, _, _ = struct.unpack_from(ph_fmt, d, e_phoff + i * e_phentsize)
            if p_type == 3:
                interp = d[p_offset:p_offset + p_filesz].rstrip(b'\x00').decode('utf-8', 'replace')
            elif p_type == 2:
                has_dynamic_phdr = True
        shs = [struct.unpack_from(sh_fmt, d, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        sh_type_idx, sh_off_idx, sh_size_idx, sh_link_idx = 1, 4, 5, 6

    dynamic_secs = [s for s in shs if s[sh_type_idx] == 6]
    dynsym_secs = [s for s in shs if s[sh_type_idx] == 11]

    needed = []
    rpath = []
    undefs = []

    if dynamic_secs and dynsym_secs:
        dynamic = dynamic_secs[0]
        dynsym = dynsym_secs[0]
        dynstr = shs[dynsym[sh_link_idx]]

        def dstr(off):
            p = dynstr[sh_off_idx] + off
            return d[p:d.index(b'\x00', p)].decode('utf-8', 'replace')

        for off in range(dynamic[sh_off_idx], dynamic[sh_off_idx] + dynamic[sh_size_idx], dyn_step):
            tag, val = struct.unpack_from(dyn_fmt, d, off)
            if tag == 0:
                break
            if tag == 1:
                needed.append(dstr(val))
            elif tag in (15, 29):
                rpath.append(dstr(val))

        for off in range(dynsym[sh_off_idx], dynsym[sh_off_idx] + dynsym[sh_size_idx], sym_step):
            if ei_class == 1:
                st_name, _, _, _, _, st_shndx = struct.unpack_from(sym_fmt, d, off)
            else:
                st_name, _, _, st_shndx, _, _ = struct.unpack_from(sym_fmt, d, off)
            if st_name and st_shndx == 0:
                undefs.append(dstr(st_name))
        undefs.sort()

    # Detect PT_DYNAMIC/SHT_DYNAMIC statically
    is_static = (not interp) and (not has_dynamic_phdr) and (not dynamic_secs)

    return {
        'size': len(d),
        'class': ei_class,
        'data': ei_data,
        'type': e_type,
        'machine': e_machine,
        'flags': e_flags,
        'interp': interp,
        'is_static': is_static,
        'needed': needed,
        'rpath': rpath,
        'undefs': undefs,
    }


def main():
    # Support legacy invocation: check_elf.py <elf> <symfile>
    argv = sys.argv[1:]
    if len(argv) == 2 and not argv[1].startswith('-'):
        argv = [argv[0], '--expect-arch', 'armv7', '--expect-link', 'dynamic', '--syms', argv[1]]

    ap = argparse.ArgumentParser(description='Audit ELF binary ABI and linking.')
    ap.add_argument('path', help='Path to ELF executable')
    ap.add_argument('--expect-arch', choices=sorted(ARCH_SPECS.keys()))
    ap.add_argument('--expect-link', choices=['dynamic', 'static'])
    ap.add_argument('--syms', help='Optional verified symbol allowlist (e.g. libcrypto_1_1_syms.txt)')
    args = ap.parse_args(argv)

    info = parse_elf(args.path)
    cls_str = 'ELF32' if info['class'] == 1 else 'ELF64'
    end_str = 'LE' if info['data'] == 1 else 'BE'
    mach_str = MACHINE_NAMES.get(info['machine'], str(info['machine']))
    link_str = 'static' if info['is_static'] else 'dynamic'
    bad_t64 = [u for u in info['undefs'] if 'time64' in u or 'gettime64' in u]

    print(
        f"ELF: {cls_str} {end_str} {mach_str}({info['machine']}) "
        f"size={info['size']} type={info['type']} flags=0x{info['flags']:x} "
        f"link={link_str} interp={info['interp'] or 'none'}"
    )
    print(f"NEEDED: {info['needed']} RPATH: {info['rpath']}")
    print(f"UNDEFS: {len(info['undefs'])} BAD_TIME64: {bad_t64}")

    if info['rpath']:
        print('ERROR: unexpected RPATH/RUNPATH!', file=sys.stderr)
        sys.exit(2)
    if bad_t64:
        print('ERROR: unresolved musl 1.2 time64 symbols!', file=sys.stderr)
        sys.exit(3)

    if args.expect_arch:
        spec = ARCH_SPECS[args.expect_arch]
        if info['class'] != spec['class']:
            print(f"ERROR: expected ELF class {spec['class']}, got {info['class']}", file=sys.stderr)
            sys.exit(4)
        if info['data'] != spec['data']:
            print(f"ERROR: expected ELF endianness {spec['data']}, got {info['data']}", file=sys.stderr)
            sys.exit(5)
        if info['machine'] != spec['machine']:
            print(f"ERROR: expected e_machine {spec['machine']}, got {info['machine']}", file=sys.stderr)
            sys.exit(6)
        if args.expect_arch == 'mipsel':
            # EF_MIPS_ABI_O32 = 0x00001000
            if (info['flags'] & 0x0000F000) != 0x00001000:
                print(f"ERROR: mipsel binary is not O32 ABI (e_flags=0x{info['flags']:x})", file=sys.stderr)
                sys.exit(7)
            # EF_MIPS_ARCH mask = 0xf0000000; 0x70000000 is mips32r2
            arch_bits = info['flags'] & 0xF0000000
            print(f"MIPS: e_flags=0x{info['flags']:x} abi=O32 arch_bits=0x{arch_bits:x}")

    if args.expect_link == 'static':
        if not info['is_static']:
            print(f"ERROR: expected static binary, got dynamic (interp={info['interp']}, needed={info['needed']})", file=sys.stderr)
            sys.exit(8)
    elif args.expect_link == 'dynamic':
        if info['is_static']:
            print('ERROR: expected dynamic binary, got static', file=sys.stderr)
            sys.exit(9)
        if args.expect_arch:
            spec = ARCH_SPECS[args.expect_arch]
            if info['interp'] != spec['interp']:
                print(f"ERROR: expected interp {spec['interp']}, got {info['interp']}", file=sys.stderr)
                sys.exit(10)
            for req in spec['needed_req']:
                if req not in info['needed']:
                    print(f"ERROR: missing required NEEDED library: {req}", file=sys.stderr)
                    sys.exit(11)

    if args.syms:
        with open(args.syms, 'r', encoding='utf-8') as f:
            verified = {line.strip() for line in f if line.strip() and not line.startswith('#')}
        ossl_like = [u for u in info['undefs'] if u in verified]
        other = [u for u in info['undefs'] if u not in verified]
        print(f"OSSL_VERIFIED: {len(ossl_like)} NON_OSSL(libc/libm/pthread): {other}")

    print('[OK] ELF audit passed.')


if __name__ == '__main__':
    main()
