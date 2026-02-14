#!/usr/bin/env python

# this file verifies if the indexes of the 64 bit fixed permutation of
# step 2 of sbt is according to my reverse engineering as seen in
# bitpermbit. as this list of bits is very different from the list of
# bits shown on the sbt page of the cryptomuseum.

# this is using the byte/bit indexes as reverse engineered and
# verified by emulator and reimplementation against test vectors
def bitperm(cb):
   return bytes(sum(((cb[by] >> bi) & 1) << (7-i) for i, (by, bi) in enumerate(b))
       for b in (((4,4),(1,5),(3,1),(7,6),(0,5),(6,0),(5,7),(2,3)),
                 ((3,2),(0,7),(7,1),(1,0),(6,3),(4,5),(5,4),(2,0)),
                 ((7,5),(3,3),(1,3),(5,1),(0,3),(2,4),(6,2),(4,1)),
                 ((5,5),(3,0),(0,1),(4,3),(1,6),(6,7),(2,2),(7,3)),
                 ((2,5),(6,4),(4,7),(0,6),(5,6),(7,7),(3,5),(1,2)),
                 ((6,5),(4,2),(3,6),(5,2),(1,7),(2,6),(7,4),(0,2)),
                 ((5,0),(7,2),(1,4),(3,4),(4,6),(6,1),(0,0),(2,1)),
                 ((6,6),(0,4),(1,1),(7,0),(3,7),(2,7),(4,0),(5,3)))
   )

# this is the above indexes converted into one continous 0..63
# left-to-right indexes of the 64 bit vector.
# this is the indexes that we try to verify and contrast with the
# indexes published by the cryptomuseum.
def bitpermbit(cb):
    bits = f"{cb:064b}"
    return sum(int(bits[x]) << (63-i) for i,x in enumerate((35, 10, 30, 57, 2, 55, 40, 20,
                                                            29, 0, 62, 15, 52, 34, 43, 23,
                                                            58, 28, 12, 46, 4, 19, 53, 38,
                                                            42, 31, 6, 36, 9, 48, 21, 60,
                                                            18, 51, 32, 1, 41, 56, 26, 13,
                                                            50, 37, 25, 45, 8, 17, 59, 5,
                                                            47, 61, 11, 27, 33, 54, 7, 22,
                                                            49, 3, 14, 63, 24, 16, 39, 44))
               )

# test vector from emulator/reimplementation
cb0=0x86820280c3c181c0.to_bytes(8,byteorder="big")
cb1 = bitperm(cb0)
assert cb1 == 0x164001242c09892a.to_bytes(8,byteorder="big")

cb1b = bitpermbit(0x86820280c3c181c0)
assert cb1b == 0x164001242c09892a

# symbolic testing, instead of concrete values, we have a distinct
def split_by_n(obj, n):
  # src https://stackoverflow.com/questions/9475241/split-string-every-nth-character
  return [obj[i:i+n] for i in range(0, len(obj), n)]

# same as above but instead of algebraic symbolic
def bitperm_sym(cb):
   return [cb[by][7-bi] for by, bi in ((4,4),(1,5),(3,1),(7,6),(0,5),(6,0),(5,7),(2,3),
                                       (3,2),(0,7),(7,1),(1,0),(6,3),(4,5),(5,4),(2,0),
                                       (7,5),(3,3),(1,3),(5,1),(0,3),(2,4),(6,2),(4,1),
                                       (5,5),(3,0),(0,1),(4,3),(1,6),(6,7),(2,2),(7,3),
                                       (2,5),(6,4),(4,7),(0,6),(5,6),(7,7),(3,5),(1,2),
                                       (6,5),(4,2),(3,6),(5,2),(1,7),(2,6),(7,4),(0,2),
                                       (5,0),(7,2),(1,4),(3,4),(4,6),(6,1),(0,0),(2,1),
                                       (6,6),(0,4),(1,1),(7,0),(3,7),(2,7),(4,0),(5,3))]

# same as above but instead of algebraic symbolic
def bitpermbit_sym(bits):
    bits=''.join(''.join(x) for x in bits)
    return [bits[x] for x in (35, 10, 30, 57, 2, 55, 40, 20,
                              29, 0, 62, 15, 52, 34, 43, 23,
                              58, 28, 12, 46, 4, 19, 53, 38,
                              42, 31, 6, 36, 9, 48, 21, 60,
                              18, 51, 32, 1, 41, 56, 26, 13,
                              50, 37, 25, 45, 8, 17, 59, 5,
                              47, 61, 11, 27, 33, 54, 7, 22,
                              49, 3, 14, 63, 24, 16, 39, 44)]

allchars=list(chr(x) for x in range(ord('a'),ord('z')+1))
allchars.extend(list(chr(x) for x in range(ord('A'),ord('Z')+1)))
allchars.extend(list(chr(x) for x in range(ord('0'),ord('9')+1)))
allchars.extend(list(chr(x) for x in range(0x1d400,0x1d467+1)))

# symbol for each bit position (a-zA-Z0-9𝐀𝐁)
cb0sym = split_by_n(allchars[:8*8], 8)
# cb0sym == abcdefgh ijklmnop qrstuvwx yzABCDEF GHIJKLMN OPQRSTUV WXYZ0123 456789𝐀𝐁

print(' '.join((''.join(x) for x in cb0sym)))

cb1sym = bitperm_sym(cb0sym)
print(' '.join(split_by_n(''.join(cb1sym),8)))
cb1bsym = bitpermbit_sym(cb0sym)
print(' '.join(split_by_n(''.join(cb1bsym),8)))

assert cb1sym == cb1bsym

# this confirms my fixed bit permutation indexes are correct.

# cryptomuseum published order
def bitpermbit_cm_sym(bits):
    bits=''.join(''.join(x) for x in bits)
    return [bits[x-1] for x in (10, 60, 55,  8, 33, 41, 32, 21,
                                24,  6, 52, 36, 26, 15, 64, 47,
                                11, 30, 34, 22, 49, 42,  4, 62,
                                43, 12, 25, 58, 18,  1, 35, 54,
                                19, 40, 63, 29, 50,  9, 46,  5,
                                3, 37, 53, 23, 61, 44, 14, 31,
                                38, 57,  7, 56, 13, 27, 20, 48,
                                28, 51, 39,  2, 59, 16, 17, 45)]

cb1cmsym = bitpermbit_cm_sym(cb0sym)
print(' '.join(split_by_n(''.join(cb1cmsym),8)))

# symbolically looks completely different
