import struct, sys
path, symfile = sys.argv[1:]
verified_ossl = {l.strip() for l in open(symfile) if l.strip() and not l.startswith('#')}
d = open(path, 'rb').read()
assert d[:4] == b'\x7fELF' and d[4] == 1 and d[5] == 1, 'not ELF32 LE'
e_type, e_machine, _, _, e_phoff, e_shoff, e_flags = struct.unpack_from('<HHIIIII', d, 16)
e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHHHHH', d, 40)
interp = ''
for i in range(e_phnum):
    p_type, p_offset, _, _, p_filesz, _, _, _ = struct.unpack_from('<IIIIIIII', d, e_phoff + i * e_phentsize)
    if p_type == 3:
        interp = d[p_offset:p_offset+p_filesz].rstrip(b'\x00').decode()
shs = [struct.unpack_from('<IIIIIIIIII', d, e_shoff + i * e_shentsize) for i in range(e_shnum)]
dynamic = [s for s in shs if s[1] == 6][0]
dynsym = [s for s in shs if s[1] == 11][0]
dynstr = shs[dynsym[6]]
def dstr(off):
    p = dynstr[4] + off
    return d[p:d.index(b'\x00', p)].decode()
needed = []
rpath = []
for off in range(dynamic[4], dynamic[4] + dynamic[5], 8):
    tag, val = struct.unpack_from('<Ii', d, off)
    if tag == 1: needed.append(dstr(val))
    elif tag in (15, 29): rpath.append(dstr(val))
undefs = sorted(dstr(st_name) for off in range(dynsym[4], dynsym[4] + dynsym[5], 16)
                for st_name, _, _, _, _, st_shndx in [struct.unpack_from('<IIIBBH', d, off)]
                if st_name and st_shndx == 0)
bad_t64 = [u for u in undefs if 'time64' in u or 'gettime64' in u]
print(f'ELF: size={len(d)} type={e_type} machine={e_machine} flags=0x{e_flags:x} interp={interp}')
print(f'NEEDED: {needed} RPATH: {rpath}')
print(f'UNDEFS: {len(undefs)} BAD_TIME64: {bad_t64}')
if rpath:
    print('WARNING: unexpected RPATH/RUNPATH!', file=sys.stderr); sys.exit(2)
if bad_t64:
    print('ERROR: unresolved musl 1.2 time64 symbols (incompatible with router musl 1.1.24)!', file=sys.stderr); sys.exit(3)
ossl_like = [u for u in undefs if u in verified_ossl]
other = [u for u in undefs if u not in verified_ossl]
print(f'OSSL_VERIFIED: {len(ossl_like)} NON_OSSL(libc/libm/pthread): {other}')
