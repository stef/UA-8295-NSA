#!/usr/bin/env python

from collections import Counter

def count_bits(charset):
   bits = Counter()
   total = 0
   for c in charset:
       total+=1
       for i, b in enumerate(f"{c:06b}"):
           bits[i]+=int(b)
   for b,v in sorted(bits.items()):
       print(6-b, v, v / total)

def str_stats(txt):
    print(len(txt), txt)
    count_bits([ord(c) % 0x3f for c in txt] + [0x1f]*(len(txt)%3))

#print('all', len(list(range(1,27)) + [ord(x) for x in ' .-,0123456789'] + [0x1f]))
#count_bits(list(range(1,27)) + [ord(x) for x in ' .-,0123456789'] + [0x1f])
print('all', len(list(range(1,27)) + [ord(x) for x in ' .-,0123456789']))
count_bits(list(range(1,27)) + [ord(x) for x in ' .-,0123456789'])
#print('no numbers')
#count_bits(list(range(1,27)) + [ord(x) for x in ' .-,'] + [0x1f])
print('no numbers')
count_bits(list(range(1,27)) + [ord(x) for x in ' .-,'])
#print('alpha')
#count_bits(list(range(1,27)) + [0x1f])
print('alpha')
count_bits(list(range(1,27)))

str_stats("HELLO WORLD")
str_stats("NICHTS ZU MELDEN")
str_stats("DER FEIND LAUSCHT MIT")

def forbidden(charset):
   print('\n'.join([('\t' if c not in charset else '') + f"{c:06b}" for c in range(1,0x40)]))

forbidden(list(range(1,27)) + [ord(x) for x in ' .-,0123456789'])
