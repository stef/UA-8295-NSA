#!/usr/bin/env python

import angr, claripy, IPython, sys, time, datetime, logging
from claripy import BVS, BVV, Solver, Or, RotateLeft, RotateRight, And, If
from angr.block import CapstoneInsn
#from angr.procedures.libc.memset import memset
#from angr.procedures.libc.memcpy import memcpy
from binascii import unhexlify
from inspect import getframeinfo, stack

l = logging.getLogger("angr")

# silence some annoying logs
l.setLevel("ERROR")

from itertools import zip_longest
def split_by_n(iterable, n):
    return zip_longest(*[iter(iterable)]*n, fillvalue='')

SBOX = [0xF4, 0xAF, 0x8A, 0xD1, 0x3B, 0x02, 0xE8, 0x20,   0xCD, 0x65, 0x96, 0x1C, 0x47, 0xB3, 0x79, 0x5E,
        0x18, 0x8B, 0xE3, 0xAE, 0x7D, 0x4A, 0x94, 0xDF,   0x69, 0x30, 0xBC, 0x56, 0xF5, 0x07, 0x21, 0xC2,
        0xBD, 0x72, 0x9C, 0x59, 0xAE, 0x17, 0xF3, 0x61,   0x24, 0xC8, 0x40, 0xDF, 0xE6, 0x8A, 0x35, 0x0B,
        0x27, 0x4D, 0x56, 0xC8, 0x91, 0xB3, 0x70, 0x84,   0xF5, 0xEF, 0xD2, 0xAE, 0x3A, 0x1C, 0x0B, 0x69,
        0x47, 0x9F, 0x80, 0x5C, 0x0A, 0x68, 0xA1, 0xEB,   0xB9, 0x2D, 0x75, 0xF3, 0x1E, 0x32, 0xD6, 0xC4,
        0xB3, 0xAE, 0xED, 0x09, 0x91, 0xD4, 0x38, 0x26,   0x6A, 0xC0, 0xFB, 0x75, 0x82, 0x5F, 0x4C, 0x17,
        0x59, 0x27, 0x16, 0x4D, 0xDB, 0xEF, 0x04, 0x9C,   0xF0, 0xB8, 0x62, 0xCE, 0x3A, 0xA1, 0x73, 0x85,
        0x18, 0x5D, 0x47, 0x6E, 0xC5, 0xA0, 0x9B, 0xFA,   0x32, 0xE3, 0x8C, 0x01, 0xDF, 0x74, 0x29, 0xB6]

lupb = False

threadid=None
if len(sys.argv) == 2:
    if 0<= int(sys.argv[1])< 4:
        threadid=int(sys.argv[1])
    else:
        print("thread id must be between 0 & 3")
        sys.exit(1)

asserted = set()
def assert_once(v):
    caller = getframeinfo(stack()[1][0])
    if caller.lineno in asserted: return
    asserted.add(caller.lineno)
    assert v

def concat(l):
    l = list(l)
    return l[0].concat(*l[1:])

def set_byte(array, pos, val):
    if pos < ((len(array) // 8) - 1):
        return concat((array.get_bytes(0,pos), val, array.get_bytes(pos+1,7-pos)))
    else:
        return concat((array.get_bytes(0,pos), val))

def get_sboxes(sbox):
    return [{'hi': tuple((x>>4) for x in t),
            'lo': tuple((x&0xf) for x in t)}
            for t in split_by_n(sbox,16)]

def moebius(f,n):
    blocksize=1
    for step in range(1,n+1):
        source=0
        while(source < (1<<n)):
            target = source + blocksize
            for i in range(blocksize):
                f[target+i]^=f[source+i]
            source+=2*blocksize
        blocksize*=2

def get_anfs():
   mappings = get_sboxes(SBOX)
   res = {}

   fs=[{'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]}]

   ms=[{'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]},
       {'hi': [[0]*16,[0]*16,[0]*16,[0]*16], 'lo': [[0]*16,[0]*16,[0]*16,[0]*16]}]

   for p, m in enumerate(mappings):
      #print("position", p)
      for nib in ('hi','lo'):
         #print("nibble", nib)
         for bit in range(4):
             #print("bit", bit)
             ones=0
             for i in range(16):
                 b = (m[nib][i] >> bit) & 1
                 fs[p][nib][bit][i]=b
                 ms[p][nib][bit][i]=b
                 ones+=b
             #print(''.join(f"{b}" for b in fs[p][nib][bit]), ones)
             moebius(ms[p][nib][bit],4)
             #print(''.join(f"{b}" for b in ms[p][nib][bit]), ms[p][nib][bit].count(1))
             #print()

   # these have odd number of 1 constant terms in their polinomial
   odd_const_terms = [(0, 'hi', 0), (0, 'hi', 1), (0, 'hi', 2), (0, 'hi', 3), (0, 'lo', 2),
                      (1, 'hi', 0), (1, 'lo', 3), (2, 'hi', 0), (2, 'hi', 1), (2, 'hi', 3),
                      (2, 'lo', 0), (2, 'lo', 2), (2, 'lo', 2), (2, 'lo', 3), (3, 'hi', 1),
                      (3, 'lo', 0), (3, 'lo', 1), (3, 'lo', 2), (4, 'hi', 2), (4, 'lo', 0),
                      (4, 'lo', 1), (4, 'lo', 2), (5, 'hi', 0), (5, 'hi', 1), (5, 'hi', 3),
                      (5, 'lo', 0), (5, 'lo', 1), (6, 'hi', 0), (6, 'hi', 2), (6, 'lo', 0),
                      (6, 'lo', 3), (7, 'hi', 0), (7, 'lo', 3)]
   for p in range(8):
      for nib in ('hi','lo'):
         for j, (f, m) in enumerate(zip(fs[p][nib],ms[p][nib])):
             f_ = ' ^ '.join(c for c in ['&'.join(f"x{i}" for i, x in enumerate(reversed(f'{a:04b}')) if x =='1') for a in range(16) if m[a]==1] if c)
             # these have odd number of 1 constant terms in their polinomial
             if (p,nib,j) in odd_const_terms:
                 f_ = '1 ^ ' + f_
             #print((p,nib,j), f_)
             evaled =''.join(str(eval(f_, {f"x{i}":int(x) for i, x in enumerate(reversed(f'{a:04b}'))})) for a in range(16))
             #print('joined', ''.join(f"{b}" for b in f))
             #print('evaled', evaled)
             assert evaled==''.join(f"{b}" for b in f)

         f_ = []
         for j, (f, m) in enumerate(zip(fs[p][nib],ms[p][nib])):
             f_.append(' ^ '.join('('+c+')' for c in ['&'.join(f"x[{i}]" for i, x in enumerate(reversed(f'{a:04b}')) if x =='1') for a in range(16) if m[a]==1] if c))
             if (p,nib,j) in odd_const_terms:
                 f_[-1] = '1 ^ ' + f_[-1]
         #print((p,nib), ', '.join(reversed(f_)))
         res[(p,nib)] = ', '.join(reversed(f_))
   return res

def map4x4(anfs, pos, nib, x):
    #return eval(f"concat(({anfs[(pos,nib)]}))", {"x": x, "concat": lambda l: list(l)[0].concat(*l[1:])})
    return eval(anfs[(pos,nib)], {"x": x})

def boxperm(i, k, tmp):
   if(i==0):
      if (k&0xc != 0):
          return (k-4)&0xf
      k1 = (k + (tmp & 3)) % 0x100  # 1f6f
      return (((((tmp << 6) | (tmp >> 2)) + k1) & 3) | 0xc) % 0x100
   elif(i==1):
      if (k&3!=0):
          return (k-1)&0xf
      k1 = ((k << 6) | (k >> 2)) & 0xff # 1fa2 .. 1fa6
      k1 += tmp & 3                               # 1fb7, 1fbb
      tmp1 = ((((tmp << 6) | (tmp >> 2)) & 0xff) + k1) & 3
      return (((tmp1 >> 6 | (tmp1 << 2)) & 0xff) | 3) & 0xff    # 1fbd .. 1fc8
   elif(i==2):
      if (k&0xc != 0xc):
          return (k+4)&0xf
      k1 = k & 3         # 1fe3 .. 1fe7
      k1 = (k1 + (tmp & 3)) % 0x100  # 1ff8, 1fbb
      return ((((tmp << 6) | (tmp >> 2)) % 0x100) + k1) & 3 # 1ffe .. 2005
   else:
      if (k&0x3 != 3):
          return (k+1)&0xf
      k1 = (k >> 2) & 3  # 202c
      k1 = (k1 + (tmp & 3)) % 0x100  # 203d, 2041
      tmp1 = ((((tmp << 6) | (tmp >> 2)) % 0x100) + k1) & 3  # 2043 .. 2048
      return ((tmp1 << 2) | (tmp1 >> 6)) % 0x100 # 204a .. 204c

def get_boxperm_anfs():
   res = {}

   fs=[[0]*1024,[0]*1024,[0]*1024,[0]*1024]
   ms=[[0]*1024,[0]*1024,[0]*1024,[0]*1024]

   for bit in range(4):
       #print("bit", bit)
       ones=0
       for i in range(1024):
           b = (bpsbox[i] >> bit) & 1
           fs[bit][i]=b
           ms[bit][i]=b
           ones+=b
       #print(''.join(f"{b}" for b in fs[bit]), ones)
       moebius(ms[bit],10)
       #print(''.join(f"{b}" for b in ms[bit]), ms[bit].count(1))
       #print()

   # these have odd number of 1 constant terms in their polinomial
   odd_const_terms = [2,3]
   for j, (f, m) in enumerate(zip(fs,ms)):
       f_ = ' ^ '.join(c for c in ['&'.join(f"x{i}" for i, x in enumerate(reversed(f'{a:010b}')) if x =='1') for a in range(1024) if m[a]==1] if c)
       # these have odd number of 1 constant terms in their polinomial
       if j in odd_const_terms:
           f_ = '1 ^ ' + f_
       #print(j, f_)
       evaled =''.join(str(eval(f_, {f"x{i}":int(x) for i, x in enumerate(reversed(f'{a:010b}'))})) for a in range(1024))
       #print('joined', ''.join(f"{b}" for b in f))
       #print('evaled', evaled)
       assert evaled==''.join(f"{b}" for b in f)

   f_ = []
   for j, (f, m) in enumerate(zip(fs,ms)):
       f_.append(' ^ '.join('('+c+')' for c in ['&'.join(f"x[{i}]" for i, x in enumerate(reversed(f'{a:010b}')) if x =='1') for a in range(1024) if m[a]==1] if c))
       if j in odd_const_terms:
           f_[-1] = '1 ^ ' + f_[-1]
   #print((p,nib), ', '.join(reversed(f_)))
   return ', '.join(reversed(f_))

def map_boxperm(anf, x):
    return eval(anf, {"x": x})

def getFuncAddress(cfg, funcName, plt=None ):
    found = [
        addr for addr,func in cfg.kb.functions.items()
        if funcName == func.name and (plt is None or func.is_plt == plt)
    ]
    if len( found ) > 0:
        l.info("Found "+funcName+"'s address at "+hex(found[0])+"!")
        return found[0]
    else:
        raise Exception("No address found for function : "+funcName)

def getRetAddr(proj, fn):
    # let's disasm with capstone to search targets
    insn_bytes = proj.loader.memory.load(fn, 1000)
    for cs_insn in proj.arch.capstone.disasm(insn_bytes, fn):
        ins = CapstoneInsn(cs_insn)
        if ins.mnemonic == "ret":
            l.info(f"Found lfsr's return address at 0x{ins.address:x}!")
            return ins.address
    raise ValueError("failed to find ret op in {fn}")


def boxperm0(nibble_swap_index, cipherblock, thingy):
    tmp = cipherblock.get_byte((nibble_swap_index ^ 8) >> 1)
    if not (nibble_swap_index & 1):
        tmp = tmp.LShR(4)
    tmp &= 0xf
    thingy += tmp & 3 # 1f6f
    #return concat((claripy.BVV(3,6), thingy[1:0]^tmp[3:2]))
    return ((((tmp << 6) | (tmp.LShR(2))) + thingy) & 3) | 0xc; # 1f78 .. 1f7e

def boxperm1(nibble_swap_index, cipherblock, thingy):
    tmp = cipherblock.get_byte((nibble_swap_index ^ 2) >> 1)
    if not (nibble_swap_index & 1):
        tmp = tmp.LShR(4)       # 1fb3
    tmp &= 0xf          # 1fb4

    thingy = ((thingy << 6) | (thingy.LShR(2))) & 0xff # 1fa2 .. 1fa6
    thingy += tmp & 3                               # 1fb7, 1fbb
    tmp = (((tmp << 6) | (tmp.LShR(2))) + thingy) & 3
    return ((tmp.LShR(6) | (tmp << 2)) & 0xff) | 3   # 1fbd .. 1fc8

def boxperm2(nibble_swap_index, cipherblock, thingy):
    tmp = cipherblock.get_byte((nibble_swap_index ^ 4) >> 1) # 1fe9 .. 1ff1
    if not (nibble_swap_index & 1):
        tmp = tmp.LShR(4) # 1ff4
    tmp &= 0xf          # 1ff5

    thingy &= 3         # 1fe3 .. 1fe7
    thingy += tmp & 3   # 1ff8, 1fbb
    #return concat((claripy.BVV(0,6), thingy[1:0]^tmp[3:2]))
    return ((((tmp << 6) | (tmp.LShR(2))) + thingy) & 3) & 0xff # 1ffe .. 2005

def boxperm3(nibble_swap_index, cipherblock, thingy):
    tmp = cipherblock.get_byte((nibble_swap_index ^ 1) >> 1)  # .. 202e..2036
    if nibble_swap_index & 1:
        tmp = tmp.LShR(4) #2039
    tmp &= 0xf          # 203a

    thingy = (thingy.LShR(2)) & 3  # 202c
    thingy += tmp & 3           # 203d, 2041
    tmp = ((((tmp << 6) | (tmp.LShR(2))) + thingy) & 3) # 2043 .. 2048
    return ((tmp << 2) | (tmp.LShR(6))) & 0xff # 204a .. 204c

def sbt(s, ctrlvar, state, lupb=False):
    global prev
    cur = time.time()
    delta = datetime.timedelta(seconds=cur - prev)
    prev = cur
    print(f"[s] {delta} running core sbt")

    cipherblock = concat(state.get_byte(i) for i in range(8))
    for i in range(8):
        tmp = ((cipherblock.get_byte(0) ^ cipherblock.get_byte(4)).LShR(1)) | ((cipherblock.get_byte(1) ^ cipherblock.get_byte(5)) << 7)
        cipherblock = concat((cipherblock.get_bytes(1,7), tmp))
    # 1d3c
    #assert_once(s.solution(cipherblock, 0x86820280c3c181c0, extra_constraints=[key == b'\x01'*15]))
    state = cipherblock

    # step 2 fixed bit permutation
    cipherblock = concat((
        cipherblock.get_byte(by)[bi]
        for by, bi in ((4,4),(1,5),(3,1),(7,6),(0,5),(6,0),(5,7),(2,3),
                       (3,2),(0,7),(7,1),(1,0),(6,3),(4,5),(5,4),(2,0),
                       (7,5),(3,3),(1,3),(5,1),(0,3),(2,4),(6,2),(4,1),
                       (5,5),(3,0),(0,1),(4,3),(1,6),(6,7),(2,2),(7,3),
                       (2,5),(6,4),(4,7),(0,6),(5,6),(7,7),(3,5),(1,2),
                       (6,5),(4,2),(3,6),(5,2),(1,7),(2,6),(7,4),(0,2),
                       (5,0),(7,2),(1,4),(3,4),(4,6),(6,1),(0,0),(2,1),
                       (6,6),(0,4),(1,1),(7,0),(3,7),(2,7),(4,0),(5,3))
    ))
    #assert_once(s.solution(cipherblock, 0x164001242c09892a, extra_constraints=[key == b'\x01'*15]))

    ctrlvar_iter_ctrl = 0x9c
    for round in range(8):
        cur = time.time()
        delta = datetime.timedelta(seconds=cur - prev)
        prev = cur
        print(f"[{round}] {delta} running sbt round")

        # see updctrlvar.py
        if (ctrlvar_iter_ctrl & 0x80): # 5
            ctrlvar = concat((ctrlvar[32:28], ctrlvar[55:33], ctrlvar[4:0], ctrlvar[27:5]))
        else: #2
            ctrlvar = concat((ctrlvar[29:28],ctrlvar[55:30],ctrlvar[1:0],ctrlvar[27:2]))

        #re = s.eval(ctrlvar,1, extra_constraints=[key == b'\x01'*15])[0]
        #print(f"cv: {re:014x}")

        ctrlvar_iter_ctrl = ((ctrlvar_iter_ctrl << 1) | (ctrlvar_iter_ctrl >> 7)) & 0xff # 1e5c .. 1e5f

        #re = s.eval(state,1, extra_constraints=[key == b'\x01'*15])[0]
        #print(f"state0: {re:016x}")

        nibble_swap_ctrl_words = concat((state.get_byte(3-i) for i in range(4)))

        #re = s.eval(nibble_swap_ctrl_words,1, extra_constraints=[key == b'\x01'*15])[0]
        #print(f"nscw0: {re:08x}")

        state = concat((state.get_byte(7),state.get_bytes(0,7)))

        #re = s.eval(state,1, extra_constraints=[key == b'\x01'*15])[0]
        #print(f"state1: {re:016x}")

        nibble_swap_ctrl_words = concat((
            (nibble_swap_ctrl_words.get_byte(0) ^ concat((ctrlvar.get_byte(by)[bi] for by,bi in
                                                        ((1,5), (4,1), (1,2), (5,6), (2,7), (5,3), (2,4), (5,0))))),
            (nibble_swap_ctrl_words.get_byte(1) ^ concat((ctrlvar.get_byte(by)[bi] for by,bi in
                                                        ((2,1), (6,5), (3,6), (6,2), (0,7), (3,3), (0,4), (3,0))))),
            (nibble_swap_ctrl_words.get_byte(2) ^ concat((ctrlvar.get_byte(by)[bi] for by,bi in
                                                        ((0,1), (4,5), (1,6), (4,2), (1,3), (5,7), (1,0), (5,4))))),
            (nibble_swap_ctrl_words.get_byte(3) ^ concat((ctrlvar.get_byte(by)[bi] for by,bi in
                                                        ((2,5), (5,1), (2,2), (6,6), (3,7), (6,3), (3,4), (6,0))))) # 1f2c
        ))
        #re = s.eval(nibble_swap_ctrl_words,1, extra_constraints=[key == b'\x01'*15])[0]
        #print(f"nscw: {re:08x}")
        #assert_once(s.solution(nibble_swap_ctrl_words, 0x840a8a82, extra_constraints=[key == b'\x01'*15]))

        nibble_swap_index = 0
        for i in range(4):
            nibble_swap_ctrl = nibble_swap_ctrl_words.get_byte(i)
            while(True):
                #re = s.eval(nibble_swap_ctrl,1, extra_constraints=[key == b'\x01'*15])[0]
                #print(f"nibble_swap_ctrl: {re:02x} {re>>6}")
                tmp = cipherblock.get_byte(nibble_swap_index >> 1)
                #re = s.eval(tmp,1, extra_constraints=[key == b'\x01'*15])[0]
                #print(f"nsi: {0x2d+(nibble_swap_index >> 1):02x} {re:02x} ")
                if not (nibble_swap_index & 1):
                    tmp = tmp.LShR(4)
                tmp &= 0xf
                thingy = tmp

                #re = s.eval(thingy,1, extra_constraints=[key == b'\x01'*15])[0]
                #print(f"thingy: {re:02x}")

                #re = s.eval(tmp,1, extra_constraints=[key == b'\x01'*15])[0]
                #print(f"tmp: {re:02x}")

                tmp1 = nibble_swap_ctrl.LShR(6)

                #tmp1map = {8241}[tmp1]
                #tmpindex = concat(( (tmp1[0]^1) & (tmp1[1]^1),
                #                    (tmp1[0]^1) &  tmp1[1],
                #                     tmp1[0]    & (tmp1[1]^1),
                #                     tmp1[0]    &  tmp1[1]))
                #tmpindex = BVV(0,4).concat((nibble_swap_index ^ tmpindex) >> 1)
                #tmpindex=((64 + 7) // 8 - 1 - tmpindex)*8+7
                #re = s.eval(tmp1,1, extra_constraints=[key == b'\x01'*15])[0]
                #re1 = s.eval(tmpindex,1, extra_constraints=[key == b'\x01'*15])[0]
                #print(f"tmp1: {re:02x} -> {re1:02x}")
                #xtmp = cipherblock.Extract(tmpindex+7, tmpindex, cipherblock)
                #xtmp = cipherblock.LShR(tmpindex)
                if lupb:
                   xtmp = If(tmp1 == 0,
                             cipherblock.get_byte((nibble_swap_index ^ 8) >> 1).LShR(4 * (1 ^ nibble_swap_index&1)),
                          If(tmp1 == 1,
                             cipherblock.get_byte((nibble_swap_index ^ 2) >> 1).LShR(4 * (1 ^ nibble_swap_index&1)),
                          If(tmp1 == 2,
                             cipherblock.get_byte((nibble_swap_index ^ 4) >> 1).LShR(4 * (1 ^ nibble_swap_index&1)),
                             cipherblock.get_byte((nibble_swap_index ^ 1) >> 1).LShR(4 * (nibble_swap_index&1)))))

                   #ri = s.eval(tmp1[1:0],1, extra_constraints=[key == b'\x01'*15])[0]
                   #rtmp = s.eval(xtmp[3:0],1, extra_constraints=[key == b'\x01'*15])[0]
                   #rthingy = s.eval(thingy[3:0],1, extra_constraints=[key == b'\x01'*15])[0]
                   #print(f"{ri:02x} {rtmp:04b} {rthingy:04b}")
                   thingy = BVV(0,4).concat(concat(map_boxperm(bp_anf, concat((tmp1[1:0], thingy[3:0], xtmp[3:0])))))
                else:
                   thingy = If((tmp1) == 0,
                               If((tmp&0xc) == 0,
                                  boxperm0(nibble_swap_index, cipherblock, thingy),
                                  (thingy - 4) & 0xff),
                            If((tmp1) == 1,
                               If((tmp&0x3) == 0,
                                  boxperm1(nibble_swap_index, cipherblock, thingy),
                                  (thingy - 1) & 0xff),
                            If((tmp1) == 2,
                               If((tmp&0xc) == 0xc,
                                  boxperm2(nibble_swap_index, cipherblock, thingy),
                                  (thingy+4) & 0xff),
                               If((tmp&0x3) == 3,
                                  boxperm3(nibble_swap_index, cipherblock, thingy),
                                  (thingy+1) & 0xff)
                               )))

                #re = s.eval(thingy,1, extra_constraints=[key == b'\x01'*15])[0]
                #print(f"thingy: {re:02x}")

                r1 = nibble_swap_index >> 1
                tmp = cipherblock.get_byte(r1) # 2058
                if not (nibble_swap_index & 1):
                  tmp &= 0xf
                  cipherblock = set_byte(cipherblock, r1, tmp)  # 205d
                  tmp = thingy
                  tmp = ((tmp << 4) | (tmp.LShR(4))) & 0xff   # 2060
                else:
                  tmp &= 0xf0       # 2063 ..
                  cipherblock = set_byte(cipherblock, r1, tmp)
                  tmp = thingy      # 2066

                cipherblock = set_byte(cipherblock, r1, cipherblock.get_byte(r1) | tmp)

                #re = s.eval(cipherblock,1, extra_constraints=[key == b'\x01'*15])[0]
                #print(f"cb: {re:016x}")
                nibble_swap_ctrl = ((nibble_swap_ctrl << 2) | (nibble_swap_ctrl.LShR(6))) & 0xff # 2072 .. 2076
                nibble_swap_index+=1
                if((nibble_swap_index & 3) == 0): break
        #print("eobp ", end='')
        #re = s.eval(cipherblock,1, extra_constraints=[key == b'\x01'*15])[0]
        #print(f"cb: {re:016x}")
        #assert_once(s.solution(cipherblock, 0x52ffec68684dc5de, extra_constraints=[key == b'\x01'*15]))
        # step 6 fix byte permutation
        cipherblock = concat((
            cipherblock.get_byte(3),
            cipherblock.get_byte(5),
            cipherblock.get_byte(1),
            cipherblock.get_byte(4),
            cipherblock.get_byte(6),
            cipherblock.get_byte(0),
            cipherblock.get_byte(7),
            cipherblock.get_byte(2)))

        #print("fbp ", end='')
        #re = s.eval(cipherblock,1, extra_constraints=[key == b'\x01'*15])[0]
        #print(f"cb: {re:016x}")

        #step 8 nibble switch
        tmp = concat((ctrlvar.get_byte(by)[bi] for by, bi in ((3, 5), (6, 1), (0, 6), (3, 2), (0, 3), (4, 7), (0, 0), (4, 4))))
        cf = ctrlvar.get_byte(6)[1]
        for i in range(8):
            tbit = tmp[0];
            tmp = concat((cf, tmp[7:1]))
            cf = tbit
            tmp1 = cipherblock.get_byte(i)
            cipherblock = set_byte(cipherblock,i,tmp)
            tmp = tmp1
            tmp = If(cf == 1,
                     ((tmp & 0xf) << 4) | ((tmp & 0xf0).LShR(4)),
                     tmp)
            tmp1 = cipherblock.get_byte(i)
            cipherblock = set_byte(cipherblock,i,tmp)
            tmp = tmp1

        #re = s.eval(cipherblock,1, extra_constraints=[key == b'\x01'*15])[0]
        #print(f"ns cb: {re:016x}")

        # step 10 SBOXes
        for i in range(8):
            tmp = cipherblock.get_byte(i)
            cipherblock = set_byte(cipherblock,i,concat((map4x4(sbox_anfs,i,"hi",tmp[7:4]) + map4x4(sbox_anfs,i,"lo",tmp[3:0]))))

        #assert_once(s.solution(cipherblock, 0xed770b7518dda32f, extra_constraints=[key == b'\x01'*15]))
        #if round == 3:
        #    assert_once(s.solution(cipherblock, 0x50c7f3128eac6912, extra_constraints=[key == b'\x01'*15]))

        #re = s.eval(cipherblock,1, extra_constraints=[key == b'\x01'*15])[0]
        #print(f"rnd cb: {re:016x}")

    #re = s.eval(cipherblock,1, extra_constraints=[key == b'\x01'*15])[0]
    #print(f"cb: {re:016x}")

    return cipherblock, state

def unscramble(ct):
   CY = 0
   output = []
   buf = [0,0,0]
   for grp in ct[:-1].split(b' ')[1:]:
     r0 = 0
     for tmp in grp:
        tmp-=1
        tmp = ((tmp >> 4) | (tmp << 4)) & 0xff
        CY = 1
        for j in range(4):
          # rlc a
          tbit = CY
          CY = tmp & 0x80
          tmp = ((tmp << 1) & 0xff) |  tbit
          # xchg a,intmemabc[r0]
          tmp1 = tmp
          tmp = buf[r0]
          buf[r0] = tmp1
          # rrc a
          tbit = CY
          CY = tmp & 1
          tmp = tbit | (tmp >> 1)
          # xchg a,intmemabc[r0]
          tmp1 = tmp
          tmp = buf[r0]
          buf[r0] = tmp1
          r0 +=1
          CY = 1 if r0<3 else 0
          if(r0==3): r0=0
     for r0 in range(3):
         tmp = buf[r0]
         CY = 1 if r0<2 else 0
         if(r0==2):
           # rrc a
           tbit = CY
           CY = tmp & 1
           tmp = (tbit << 7) | (tmp >> 1)
         # rrc a
         tbit = CY
         CY = tmp & 1
         tmp = ((tbit << 7) | (tmp >> 1)) & 0x3f
         output.append(tmp)
   return output

prev = start = time.time()
print("[S] 0:00:00.000000 calculating algebraic normal forms for SBOXes...")
sbox_anfs = get_anfs()
#for k, v in sbox_anfs.items():
#    print(k, v)

cur = time.time()
delta = datetime.timedelta(seconds=cur - prev)
prev = cur
print(f"[A] {delta} verifying correctness of ANF equations (comparing solutions of the equations with the lookup from the sbox table)...")
for p, m in enumerate(get_sboxes(SBOX)):
    for nib in ('hi', 'lo'):
        for x in range(16):
            r = tuple(int(c) for c in (f'{m[nib][x]:04b}'))
            x = tuple(int(c) for c in reversed(f'{x:04b}'))
            assert map4x4(sbox_anfs, p, nib, x) == r

cur = time.time()
delta = datetime.timedelta(seconds=cur - prev)
prev = cur
print(f"[B] {delta} calculating algebraic normal forms for boxperm...")
bpsbox = [boxperm(i,k,tmp) for i in range(4) for k in range(16) for tmp in range(16)]
#print(''.join(f"{x:02x}" for x in bpsbox))
bp_anf = get_boxperm_anfs()
#for k, v in sbox_anfs.items():
#    print(k, v)

cur = time.time()
delta = datetime.timedelta(seconds=cur - prev)
prev = cur
print(f"[C] {delta} verifying correctness of ANF equations (comparing solutions of the equations with the lookup from the sbox table)...")
for x in range(1024):
    r = tuple(int(c) for c in (f'{bpsbox[x]:04b}'))
    x = tuple(int(c) for c in reversed(f'{x:010b}'))
    assert map_boxperm(bp_anf, x) == r

cur = time.time()
delta = datetime.timedelta(seconds=cur - prev)
prev = cur
print(f"[M] {delta} building model (lookup/ifs: {lupb})")

s=Solver(timeout=1728000000, max_memory=110 * 1024**3)

ciphertext="GDMIG BGAMF HIGIK ACDGJ GGJOL\xfe"
testvec_cv0 = 0x6e3897f14b9b20
testvec_cbs = [0x2440e35e2fc88a7f, 0x367a2ec0ab0789cb]
next_nonce = "EPNDD"
# prevcb0[5]={0xe6, 0x3c, 0x32, 0x65, 0x9a, 0x26, 0x65, 0x76};
#cb0 2440e35e2fc88a7f
# plaintext = "2PADDING..__"

#ciphertext = "BAMLK GAFFJ EOBCP EEIMP CDAFP\xfe"
#testvec_cv0 = 0x19bea3035951f5
#testvec_cbs = [0xa074c5c8ec1a477e, 0xf4e8703e0308a769]
#ciphertext="FBFDN MLBPE IJCFF DKDJB LFNNP DMCOM LBMKM GGOKL IJHCO JOEDE LFCCK PIHDP MMHCB DJGNE CGOCL NCAAB JJAIC GPJCH GHBNP FDKNA MGJHP NICPF\xfe"
#testvec_cv0 = 0x06157a7cbc4555
#testvec_cbs = [0xac18ad815975afd9, 0x69e9fb2c9994938f, 0x2c7c4f499eda0eab, 0xa022bfd6af9bcbed,
#              0x2c07677a2e16a042, 0x63b79ece15f3abed, 0x64d45fc6c5998530, 0x3557dcce84846f57]

print(f"[i] ciphertext: {ciphertext[:-1]}")
ciphertext = bytes([(ord(c) & 0x3f) if c!='\xfe' else 0x1f
                        for c in ciphertext])
nonce = ciphertext[:5]
ciphertext = unscramble(ciphertext)

# key schedule from password key
################################

###### input_key is symbolic, and 1st and only param to the tgt fn
#####key = BVS("k",15*8, explicit_name="k")
#####
#####for b in key.chop(8):
#####    s.add(b>0)
#####    s.add(Or(b <= 26,
#####             b == b' ',
#####             b == b'.',
#####             b == b'-',
#####             b == b',',
#####             And(b'9' >= b, b >= b'0')))
#####
###### parametric_entry(nonce,key)
###### sbt_init(nonce, key)
#####state = concat([nonce[i] ^ key.get_byte(i) if i<3 else key.get_byte(i) for i in range(8)])
#####ctrlvar = key.get_bytes(8,7)
#####
######assert(s.solution(cipherblock, 0x0d04040101010101, extra_constraints=[key == b'\x01'*15]))
#####
###### sbt
#####cipherblock, state = sbt(s, ctrlvar, state)
#####ctrlvar = cipherblock.get_bytes(0,7)

# keystream generation
######################

ctrlvar = BVS('cv', 7*8, explicit_name='cv')
state    = BVV(bytes([0xf5, 0xc0, 0x7a, 0x10, 0x8a, 0xaf, 0x17, 0xcf]))
# sbt again
cipherblock, state = sbt(s, ctrlvar, state)
#assert s.solution(cipherblock, testvec_cbs[0], extra_constraints=[ctrlvar == testvec_cv0])
state = state.get_bytes(0,5).concat(nonce[:3])
# sbt_init, parametric_entry end.

cipherblocks=[cipherblock]
for i in range(1, len(ciphertext) // 8 + 1):
    cipherblock, state = sbt(s,ctrlvar,state)
    #re = s.eval(cipherblock,1, extra_constraints=[ctrlvar == testvec_cv0])[0]
    #print(f"{re:016x} == {testvec_cbs[i]:016x}")
    #assert re == testvec_cbs[i]
    #print(f"[?] block {i} ok")
    cipherblocks.append(cipherblock)

cur = time.time()
delta = datetime.timedelta(seconds=cur - prev)
prev = cur
print(f"[?] {delta} verifying testvector")
#re = s.eval(cipherblock,1, extra_constraints=[ctrlvar == 0x19bea3035951f5])[0]
#assert f"{re:016x}" == 'a074c5c8ec1a477e'
#re = s.eval(cipherblock1,1, extra_constraints=[ctrlvar == 0x19bea3035951f5])[0]
#print(f"cb1: {re:016x}")
#assert f"{re:016x}" == 'f4e8703e0308a769'
# the following times out? the previous is almost instant
for j, cb in enumerate(testvec_cbs):
   cb = cb.to_bytes(8,byteorder="big")
   for i in range( min(8, len(ciphertext)-8*j) ):
       p = (cb[i] ^ ciphertext[i+j*8]) & 0x3f
       print(f"{chr( p|(0x40 if p <= 26 else 0))}", end=' ')
print()
for j, cb in enumerate(testvec_cbs):
   cb = cb.to_bytes(8,byteorder="big")
   for i in range( min(8, len(ciphertext)-8*j) ):
       p = cb[i] & 0x3f
       print(f"{p:02x}", end='')
print()

cur = time.time()
delta = datetime.timedelta(seconds=cur - prev)
prev = cur
print(f"[c] {delta} constraining to ciphertext")

plaintext_blocks = []
for j, cb in enumerate(cipherblocks):
    pt_block = concat(( (cb.get_byte(i) ^ ciphertext[i+j*8]) & 0x3f for i in range( min(8, len(ciphertext)-8*j) )))
    #print(f"len(pt[{j}]) = {len(pt_block)}")
    for b in pt_block.chop(8):
        s.add(b!=0)
        if j == len(cipherblocks) -1:
            s.add(Or(b <= 26,
                     b == b' ',
                     b == b'.',
                     b == b'-',
                     b == b',',
                     b == 0x1f,
                     And(b'9' >= b, b >= b'0')))
        else:
            s.add(Or(b <= 26,
                     b == b' ',
                     b == b'.',
                     b == b'-',
                     b == b',',
                     And(b'9' >= b, b >= b'0')))
    plaintext_blocks.append(pt_block)

# test for known padding double _
#s.add(plaintext_blocks[1].chop(8)[3] == 0x1f)
#s.add(plaintext_blocks[1].chop(8)[2] == 0x1f)
# the following 2 constraints are equivalen to the above, but more "exact"
#s.add(cipherblocks[1].get_byte(2)[5:0] == 0x2e)
#s.add(cipherblocks[1].get_byte(3)[5:0] == 0x00)

s.add(cipherblocks[0].get_byte(0)[5:0] == 0x24)
s.add(cipherblocks[0].get_byte(1)[5:0] == 0x00)
s.add(cipherblocks[0].get_byte(2)[5:0] == 0x23)
s.add(cipherblocks[0].get_byte(3)[5:0] == 0x1e)
s.add(cipherblocks[0].get_byte(4)[5:0] == 0x2f)
s.add(cipherblocks[0].get_byte(5)[5:0] == 0x08)
s.add(cipherblocks[0].get_byte(6)[5:0] == 0x0a)
s.add(cipherblocks[0].get_byte(7)[5:0] == 0x3f)

# test for known succeeding Nonce with known delta for TL0
# for offset in range(16): print([hex((c ^ (offset + i*15)) & 0xf) for i, c in enumerate(nonce)])
# one of these rows has the correct cb0[:5]
next_nonce = [(ord(x) & 0x3f) - 1 for x in next_nonce]
cbn = cipherblocks[0].chop(4)
cbnc = [[(c ^ (offset + i*15)) & 0xf for i, c in enumerate(next_nonce)] for offset in range(16)]
s.add(Or(
    And(cbn[1]==cbnc[0][0],  cbn[3]==cbnc[0][1],  cbn[5]==cbnc[0][2],  cbn[7]==cbnc[0][3],  cbn[9]==cbnc[0][4]),
    And(cbn[1]==cbnc[1][0],  cbn[3]==cbnc[1][1],  cbn[5]==cbnc[1][2],  cbn[7]==cbnc[1][3],  cbn[9]==cbnc[1][4]),
    And(cbn[1]==cbnc[2][0],  cbn[3]==cbnc[2][1],  cbn[5]==cbnc[2][2],  cbn[7]==cbnc[2][3],  cbn[9]==cbnc[2][4]),
    And(cbn[1]==cbnc[3][0],  cbn[3]==cbnc[3][1],  cbn[5]==cbnc[3][2],  cbn[7]==cbnc[3][3],  cbn[9]==cbnc[3][4]),
    And(cbn[1]==cbnc[4][0],  cbn[3]==cbnc[4][1],  cbn[5]==cbnc[4][2],  cbn[7]==cbnc[4][3],  cbn[9]==cbnc[4][4]),
    And(cbn[1]==cbnc[5][0],  cbn[3]==cbnc[5][1],  cbn[5]==cbnc[5][2],  cbn[7]==cbnc[5][3],  cbn[9]==cbnc[5][4]),
    And(cbn[1]==cbnc[6][0],  cbn[3]==cbnc[6][1],  cbn[5]==cbnc[6][2],  cbn[7]==cbnc[6][3],  cbn[9]==cbnc[6][4]),
    And(cbn[1]==cbnc[7][0],  cbn[3]==cbnc[7][1],  cbn[5]==cbnc[7][2],  cbn[7]==cbnc[7][3],  cbn[9]==cbnc[7][4]),
    And(cbn[1]==cbnc[8][0],  cbn[3]==cbnc[8][1],  cbn[5]==cbnc[8][2],  cbn[7]==cbnc[8][3],  cbn[9]==cbnc[8][4]),
    And(cbn[1]==cbnc[9][0],  cbn[3]==cbnc[9][1],  cbn[5]==cbnc[9][2],  cbn[7]==cbnc[9][3],  cbn[9]==cbnc[9][4]),
    And(cbn[1]==cbnc[10][0], cbn[3]==cbnc[10][1], cbn[5]==cbnc[10][2], cbn[7]==cbnc[10][3], cbn[9]==cbnc[10][4]),
    And(cbn[1]==cbnc[11][0], cbn[3]==cbnc[11][1], cbn[5]==cbnc[11][2], cbn[7]==cbnc[11][3], cbn[9]==cbnc[11][4]),
    And(cbn[1]==cbnc[12][0], cbn[3]==cbnc[12][1], cbn[5]==cbnc[12][2], cbn[7]==cbnc[12][3], cbn[9]==cbnc[12][4]),
    And(cbn[1]==cbnc[13][0], cbn[3]==cbnc[13][1], cbn[5]==cbnc[13][2], cbn[7]==cbnc[13][3], cbn[9]==cbnc[13][4]),
    And(cbn[1]==cbnc[14][0], cbn[3]==cbnc[14][1], cbn[5]==cbnc[14][2], cbn[7]==cbnc[14][3], cbn[9]==cbnc[14][4]),
    And(cbn[1]==cbnc[15][0], cbn[3]==cbnc[15][1], cbn[5]==cbnc[15][2], cbn[7]==cbnc[15][3], cbn[9]==cbnc[15][4]),
    ))

#print(s.constraints)
cur = time.time()
delta = datetime.timedelta(seconds=cur - prev)
prev = cur
print(f"[?] {delta} testing decryption")

re = s.eval(plaintext_blocks[0], 1, extra_constraints=[cipherblocks[0] == testvec_cbs[0]])[0]
#re = s.eval(plaintext_blocks[0], 1, extra_constraints=[ctrlvar == testvec_cv0])[0]
#re = s.eval(plaintext_blocks[0], 1, extra_constraints=[ctrlvar == testvec_cv0, cipherblocks[0] == testvec_cbs[0]])[0]
print(f"{re:016x}")
print(bytes(c|0x40 if c<27 else c for c in re.to_bytes(8, byteorder='big')))

if threadid is not None:
    print(f"[t]                constraining ctrlvar to threadid: {threadid}")
    s.add(ctrlvar[2:1] == threadid)

cur = time.time()
delta = datetime.timedelta(seconds=cur - prev)
prev = cur
print(f"[S] {delta} solving for ctrlvar")

i=0
while s.satisfiable():
   cur = time.time()
   delta = datetime.timedelta(seconds=cur - prev)
   prev = cur
   print(f'[!] {delta} #{i} is sat')
   try:
      sol = s.eval(ctrlvar, 1)
   except claripy.errors.ClaripyZ3Error:
      cur = time.time()
      delta = datetime.timedelta(seconds=cur - prev)
      prev = cur
      print(f"[.] {delta} z3 exception total running time: {str(datetime.timedelta(seconds=cur - start))}")
      raise
   cur = time.time()
   delta = datetime.timedelta(seconds=cur - prev)
   prev = cur
   print(f'[!] {delta} #{i} we have a solution for the ctrlvar: {sol[0]:014x}')
   pt=[]
   for j, pt_block in enumerate(plaintext_blocks):
       block = s.eval(pt_block, 1, extra_constraints=[ctrlvar == sol[0]])[0]
       cur = time.time()
       delta = datetime.timedelta(seconds=cur - prev)
       prev = cur
       print(f"{delta} solved block {j} {block:016x}")
       for c in block.to_bytes(min(8, len(ciphertext)-8*j), byteorder='big'):
           pt.append(c|0x40 if c<27 else c)
   pt=bytes(pt)

   cur = time.time()
   delta = datetime.timedelta(seconds=cur - prev)
   prev = cur
   print(f"                   plaintext is:", repr(pt))
   s.add(ctrlvar!=sol[0])
   i+=1

cur = time.time()
delta = datetime.timedelta(seconds=cur - prev)
print(f"[.] {delta} total running time: {str(datetime.timedelta(seconds=cur - start))}")
