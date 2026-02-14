#!/usr/bin/env python

# r = set()
# p0 only outputs c d e f
#for k in range(16):
#    for tmp in range(16):
#        if (tmp&0xc != 0): continue
#        k1 = (k + (tmp & 3)) % 0x100  # 1f6f
#        k1 = (((((tmp << 6) | (tmp >> 2)) + k1) & 3) | 0xc) % 0x100
#        r.add(k1)
#        print(f"{k:2} {tmp:2} = {k1:2} | {k:x} {tmp:x} = {k1:x}")

# p1 only outputs 3 7 b f
#for k in range(16):
#    for tmp in range(16):
#        if (tmp&3!=0): continue
#        k1 = ((k << 6) | (k >> 2)) & 0xff # 1fa2 .. 1fa6
#        k1 += tmp & 3                               # 1fb7, 1fbb
#        tmp1 = (((tmp << 6) | (tmp >> 2)) + k1) & 3
#        k1 = (((tmp1 >> 2 | (tmp1 << 2)) & 0xff) | 3) % 0x100    # 1fbd .. 1fc8
#        print(f"{k:2} {tmp:2} = {k1:2} | {k:x} {tmp:x} = {k1:x}")
#        r.add(k1)

# p2 only outputs 0 1 2 3
#for k in range(16):
#    for tmp in range(16):
#        if (tmp&0xc != 0xc): continue
#        k1 = k & 3         # 1fe3 .. 1fe7
#        k1 = (k1 + (tmp & 3)) % 0x100  # 1ff8, 1fbb
#        k1 = ((((tmp << 6) | (tmp >> 2)) % 0x100) + k1) & 3 # 1ffe .. 2005
#        print(f"{k:2} {tmp:2} = {k1:2} | {k:x} {tmp:x} = {k1:x}")
#        r.add(k1)

# p3 only outputs 0 4 8 c
#for k in range(16):
#    for tmp in range(16):
#        if (tmp&0x3 != 3): continue
#        k1 = (k >> 2) & 3  # 202c
#        k1 = (k1 + (tmp & 3)) % 0x100  # 203d, 2041
#        tmp1 = ((((tmp << 6) | (tmp >> 2)) % 0x100) + k1) & 3  # 2043 .. 2048
#        k1 = ((tmp1 << 2) | (tmp1 >> 6)) % 0x100 # 204a .. 204c
#        print(f"{k:2} {tmp:2} = {k1:2} | {k:x} {tmp:x} = {k1:x}")
#        r.add(k1)

#print(r)

# combine all inputs into a 10-bitvector tmp1|tmp|k and map it to it's output
kstats = {k:0 for k in range(16)}
sbox = [0]*1024
for i in range(4):
    if(i==0):
        # p0 -> c d e f
        for k in range(16):
            for tmp in range(16):
                if (tmp&0xc != 0):
                    k1 = (k-4)%0x10
                    print(f"{i:02b}{tmp:04b}{k:04b} {k1:x}")
                    kstats[k1]+=1
                    sbox[(i<<8)|(tmp<<4)|k]=k1
                    continue
                k1 = (k + (tmp & 3)) % 0x100  # 1f6f
                k1 = (((((tmp << 6) | (tmp >> 2)) + k1) & 3) | 0xc) % 0x100
                print(f"{i:02b}{tmp:04b}{k:04b} {k1:x}")
                sbox[(i<<8)|(tmp<<4)|k]=k1
                kstats[k1]+=1

    elif(i==1):
        # p1 -> 3 7 b f
        for k in range(16):
            for tmp in range(16):
                if (tmp&3!=0):
                    k1 = (k-1)%0x10
                    print(f"{i:02b}{tmp:04b}{k:04b} {k1:x}")
                    kstats[k1]+=1
                    sbox[(i<<8)|(tmp<<4)|k]=k1
                    continue
                k1 = ((k << 6) | (k >> 2)) & 0xff # 1fa2 .. 1fa6
                k1 += tmp & 3                               # 1fb7, 1fbb
                tmp1 = (((tmp << 6) | (tmp >> 2)) + k1) & 3
                k1 = (((tmp1 >> 2 | (tmp1 << 2)) & 0xff) | 3) % 0x100    # 1fbd .. 1fc8
                print(f"{i:02b}{tmp:04b}{k:04b} {k1:x}")
                sbox[(i<<8)|(tmp<<4)|k]=k1
                kstats[k1]+=1

    elif(i==2):
        # p2 -> 0 1 2 3
        for k in range(16):
            for tmp in range(16):
                if (tmp&0xc != 0xc):
                    k1 = (k+4)%0x10
                    print(f"{i:02b}{tmp:04b}{k:04b} {k1:x}")
                    kstats[k1]+=1
                    sbox[(i<<8)|(tmp<<4)|k]=k1
                    continue
                k1 = k & 3         # 1fe3 .. 1fe7
                k1 = (k1 + (tmp & 3)) % 0x100  # 1ff8, 1fbb
                k1 = ((((tmp << 6) | (tmp >> 2)) % 0x100) + k1) & 3 # 1ffe .. 2005
                print(f"{i:02b}{tmp:04b}{k:04b} {k1:x}")
                sbox[(i<<8)|(tmp<<4)|k]=k1
                kstats[k1]+=1

    else:
        # p3 -> 0 4 8 c
        for k in range(16):
            for tmp in range(16):
                if (tmp&0x3 != 3):
                    k1 = (k+1)%0x10
                    print(f"{i:02b}{tmp:04b}{k:04b} {k1:x}")
                    kstats[k1]+=1
                    sbox[(i<<8)|(tmp<<4)|k]=k1
                    continue
                k1 = (k >> 2) & 3  # 202c
                k1 = (k1 + (tmp & 3)) % 0x100  # 203d, 2041
                tmp1 = ((((tmp << 6) | (tmp >> 2)) % 0x100) + k1) & 3  # 2043 .. 2048
                k1 = ((tmp1 << 2) | (tmp1 >> 6)) % 0x100 # 204a .. 204c
                print(f"{i:02b}{tmp:04b}{k:04b} {k1:x}")
                sbox[(i<<8)|(tmp<<4)|k]=k1
                kstats[k1]+=1

print("distribution of output nibbles")
for i in range(16):
    print(f"{i:04b}: {kstats[i]}")
print("values where the top or bottom 2 bits have the same value are more often generated,\n"
      "with 0011/1100/1111/0000 being most commonly generated\n")

b0stats = {i:0 for i in range(4)}
b1stats = {i:0 for i in range(4)}
for i in range(16):
    for j, b in enumerate(f"{i:04b}"):
        if b=='1': b1stats[j]+=kstats[i]
        else: b0stats[j]+=kstats[i]

print("bitwise distribution of outputs")
for i in range(4):
    print(f"{i} 1:{b1stats[i]} 0:{b0stats[i]}")

def boxperm(i, k, tmp):
   if(i==0):
      if (tmp&0xc != 0):
          return (k-4)%0x10
      k += (tmp & 3) # 1f6f
      return (((((tmp << 6) | (tmp >> 2)) + k) & 3) % 0x100) | 0xc
   elif(i==1):
      if (tmp&3!=0):
          return (k-1)%0x10
      k1 = ((k << 6) | (k >> 2)) & 0xff # 1fa2 .. 1fa6
      k1 += tmp & 3                               # 1fb7, 1fbb
      tmp1 = (((tmp << 6) | (tmp >> 2)) + k1) & 3
      return (((tmp1 >> 2 | (tmp1 << 2)) & 0xff) | 3) % 0x100    # 1fbd .. 1fc8
   elif(i==2):
      if (tmp&0xc != 0xc):
          return (k+4)%0x10
      k1 = k & 3         # 1fe3 .. 1fe7
      k1 = (k1 + (tmp & 3)) % 0x100  # 1ff8, 1fbb
      return ((((tmp << 6) | (tmp >> 2)) % 0x100) + k1) & 3 # 1ffe .. 2005
   else:
      if (tmp&0x3 != 3):
          return (k+1)%0x10
      k1 = (k >> 2) & 3  # 202c
      k1 = (k1 + (tmp & 3)) % 0x100  # 203d, 2041
      tmp1 = ((((tmp << 6) | (tmp >> 2)) % 0x100) + k1) & 3  # 2043 .. 2048
      return ((tmp1 << 2) | (tmp1 >> 6)) % 0x100 # 204a .. 204c

# verify that sbox is indeed equal to boxperm
for i in range(4):
    for k in range(16):
        for tmp in range(16):
            assert boxperm(i,k,tmp) == sbox[(i<<8)|(tmp<<4)|k]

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
   res = {}

   fs=[[0]*1024,[0]*1024,[0]*1024,[0]*1024]
   ms=[[0]*1024,[0]*1024,[0]*1024,[0]*1024]

   for bit in range(4):
       #print("bit", bit)
       ones=0
       for i in range(1024):
           b = (sbox[i] >> bit) & 1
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
       print(j, f_)
       evaled =''.join(str(eval(f_, {f"x{i}":int(x) for i, x in enumerate(reversed(f'{a:010b}'))})) for a in range(1024))
       print('joined', ''.join(f"{b}" for b in f))
       print('evaled', evaled)
       assert evaled==''.join(f"{b}" for b in f)

   f_ = []
   for j, (f, m) in enumerate(zip(fs,ms)):
       f_.append(' ^ '.join('('+c+')' for c in ['&'.join(f"x[{i}]" for i, x in enumerate(reversed(f'{a:010b}')) if x =='1') for a in range(1024) if m[a]==1] if c))
       if j in odd_const_terms:
           f_[-1] = '1 ^ ' + f_[-1]
   #print((p,nib), ', '.join(reversed(f_)))
   return ', '.join(reversed(f_))

anfs = get_anfs()
print(anfs)
