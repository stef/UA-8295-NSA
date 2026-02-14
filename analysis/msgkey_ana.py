#!/usr/bin/env python

from copy import deepcopy
from collections import Counter

def split_by_n(obj, n):
  # src https://stackoverflow.com/questions/9475241/split-string-every-nth-character
  return [obj[i:i+n] for i in range(0, len(obj), n)]
allchars=list(chr(x) for x in range(ord('a'),ord('z')+1))
allchars.extend(list(chr(x) for x in range(ord('A'),ord('Z')+1)))
allchars.extend(list(chr(x) for x in range(ord('0'),ord('9')+1)))
allchars.extend(list(chr(x) for x in range(0x1d400,0x1d467+1)))

# symbol for each bit position (a-zA-Z0-9𝐀𝐁)
msgkey0 = split_by_n(allchars[:7*8], 8)

def dump_syms(syms):
   return ' '.join(''.join(x) for x in syms)

def orig_rot(buf, by):
   buf = deepcopy(buf)
   for i in range(by):
     CY = buf[3][7-4]
     for j in range(7):
       # rrc a
       tbit = CY
       CY = buf[j][7]
       buf[j] = [tbit] + buf[j][:-1]
     buf[3][7-3]=CY
   return buf

def rot(buf, by):
   tmp =  [y for x in buf for y in x]
   if by == 5:
      return split_by_n(tmp[55-32:55-27] + tmp[55-55:55-32] + tmp[55-4:55+1] + tmp[55-27:55-4], 8)
   elif by == 2:
      return split_by_n(tmp[55-29:55-27] + tmp[55-55:55-29] + tmp[55-1:55+1] + tmp[55-27:55-1], 8)
   raise ValueError(by)

def get_bits(by, bi):
   tmp =  [y for x in by for y in x]
   return [tmp[x] for x in bi]

print("msgkey", dump_syms(msgkey0))
assert orig_rot(msgkey0,5) == rot(msgkey0,5)
assert orig_rot(msgkey0,2) == rot(msgkey0,2)
#print("rot5  ", dump_syms(orig_rot(msgkey0,5)))
#print('rot   ', dump_syms(rot(msgkey0,5)))
#print("rot2  ", dump_syms(orig_rot(msgkey0,2)))
#print('rot   ', dump_syms(rot(msgkey0,2)))

msgkey = msgkey0
bitrots = [5, 2, 2, 5, 5, 5, 2, 2]
w0=[]; w1=[]; w2=[]; w3=[]; ns=[]

for round in range(8):
    msgkey = rot(msgkey,bitrots[round])

    w0.extend(get_bits(msgkey, [10, 38, 13, 41, 16, 44, 19, 47]))
    w1.extend(get_bits(msgkey, [22, 50, 25, 53, 0, 28, 3, 31]))
    w2.extend(get_bits(msgkey, [6, 34, 9, 37, 12, 40, 15, 43]))
    w3.extend(get_bits(msgkey, [18, 46, 21, 49, 24, 52, 27, 55]))
    ns.extend(get_bits(msgkey, [26, 54, 1, 29, 4, 32, 7, 35]))

#print("final ", dump_syms(msgkey))
assert msgkey == msgkey0

def disp_bitstats(buf, stats):
    c = Counter(stats)
    m = set(buf) - set(stats)
    print(''.join(sorted(m)), end=' ')
    for i, b in enumerate(stats):
        if c[b]==2:   print(f"\033[48;5;197m{b}\033[0m", end='')
        elif c[b]==3: print(f"\033[48;5;190m{b}\033[0m", end='')
        else: print(b, end='')
        if i%8==7: print(" ", end='')
    print()

disp_bitstats([y for x in msgkey0 for y in x], w0)
disp_bitstats([y for x in msgkey0 for y in x], w1)
disp_bitstats([y for x in msgkey0 for y in x], w2)
disp_bitstats([y for x in msgkey0 for y in x], w3)
disp_bitstats([y for x in msgkey0 for y in x], ns)
