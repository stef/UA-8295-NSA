#!/usr/bin/env python
import time
from binascii import unhexlify
from inspect import getframeinfo, stack

moves = []
cmts = []
def display(k, cmt, other_nibble = None):
    try:
        prev = moves[-1]
    except:
        prev = 99
    moves.append(k)
    if other_nibble is not None:
        cmt = list(cmt)
        cmt.insert(other_nibble+1, '\033[0m')
        cmt.insert(other_nibble, '\033[48;5;197m')
        cmt=''.join(cmt)
    cmts.append(cmt)

    log = []
    for e in range(min(20, len(moves)-1),0,-1):
        x = moves[-e] % 4
        y = moves[-e] // 4
        dx = (moves[-e] %  4) - (moves[-e-1] % 4)
        dy = (moves[-e] // 4) - (moves[-e-1] // 4)
        log.insert(0,((x,y),(dx,dy), cmts[-e-1], moves[-e]))

    print("\033c")
    print("map       (x, y) (dx, dy)    \tk state")
    for i in range(16):
        if i == k:
            print("\033[48;5;196m[]\033[0m", end='')
        elif i == prev:
            print("\033[48;5;197m<>\033[0m", end='')
        else:
            if i in moves[-3:-20:-1]:
                color = 248-moves[-3:-20:-1].index(i)
            else:
                color = 232
            print(f"\033[48;5;{color}m..\033[0m", end='')

        if i%4 == 3:
            if(len(log)>(i//4)):
                print(f"  {log[i//4][0]} {log[i//4][1]}    \t{log[i//4][3]:x} {log[i//4][2]}")
            else:
                print()
    for i in range(4,len(log)):
        print(f"          {log[i][0]} {log[i][1]}   \t{log[i][3]:x} {log[i][2]}")
    #time.sleep(0.3)

def get_nibble(array, index):
   if not (index%2):
      return array[index/2] >> 4
   return array[index/2] & 0xf

def get_nibble(cipherblock, index):
   k = cipherblock[index>>1]
   if not (index & 1):
       k >>= 4
   return k & 0xf

def set_nibble(cipherblock, index, k):
   if not (index & 1):
      cipherblock[index >> 1] &= 0xf
      k <<= 4   # 2060
   else:
      cipherblock[index >> 1] &= 0xf0
   cipherblock[index >> 1] |= k

def rl(x, bits=2):
  return ((x >> (8-bits)) | (x << bits)) & 0xff

cstats = {0: [], 1: [], 2: [], 3: []}
def sbt(ctrl_words, cipherblock, eocb=None):
   cipherblock = list(cipherblock)
   index = 0
   if eocb: display(0, bytes(cipherblock).hex())
   for ctrl in ctrl_words:
       while(True):
           #print(f"nsc {ctrl:02x}")
           k = get_nibble(cipherblock, index)
           other_nibble = None

           switch = ctrl >> 6
           if(switch == 0):
               if (k & 0xc) == 0:
                  other_nibble = index ^ 8
                  tmp = get_nibble(cipherblock, other_nibble)  # ((index//2) + 4) % 8 = 4,4,5,5,6,6,7,7,0,0,1,1,2,2,3,3

                  k =  (k + (tmp & 3))                      # 1f6f
                  k = ((k + (tmp >> 2)) & 3) | 0xc          # 1f78 .. 1f7e
                  #print(f"k {k:02x} 0!")
                  cstats[0].append(k)
               else:
                  k -= 4
                  #print(f"k {k:02x} 0.")
           elif(switch == 1):
               if (k & 0x3) == 0:
                  other_nibble = index ^ 2
                  tmp = get_nibble(cipherblock, other_nibble)  # ((i//2) ^ 1) % 8 = 1,1,0,0,3,3,2,2,5,5,4,4,7,7,6,6

                  k >>= 2                                   # 1fa2 .. 1fa6
                  k = k + (tmp & 3)                         # 1fb7, 1fbb
                  k = (((k + (tmp>>2)) & 3) << 2) | 3       # .. 1fc8
                  #print(f"k {k:02x} 1!")
                  cstats[1].append(k)
               else:
                  k -= 1
                  #print(f"k {k:02x} 1.")
           elif(switch == 2):
               if (k & 0xc) == 0xc:
                 other_nibble = index ^ 4
                 tmp = get_nibble(cipherblock, other_nibble)  # 1fe9 .. 1ff1 ((i//2) ^ 2) % 8 2,2,3,3,0,0,1,1,6,6,7,7,4,4,5,5

                 k &= 3                                     # 1fe3 .. 1fe7
                 k = (k + (tmp & 3))                        # 1ff8, 1fbb
                 k = (k + (tmp >>2)) & 3                    # 1ffe .. 2005
                 #print(f"k {k:02x} 2!")
                 cstats[2].append(k)
               else:
                 k += 4
                 #print(f"k {k:02x} 2.")
           else:
               if (k & 0x3) == 3:
                 other_nibble = index ^ 1
                 tmp = get_nibble(cipherblock, other_nibble)   # takes them in order, but hi/lo nibbles swapped

                 k >>= 2                                    # 202c
                 k =  (k + (tmp & 3))                       # 203d, 2041
                 k = ((k + (tmp>>2)) & 3) << 2              # 2043 .. 204c
                 #print(f"k {k:02x} 3!")
                 cstats[3].append(k)
               else:
                 k += 1
                 #print(f"k {k:02x} 3.")

           set_nibble(cipherblock, index, k)

           #re = s.eval(cipherblock,1, extra_constraints=[key == b'\x01'*15])[0]
           #print(f"cb: {re:016x}")
           ctrl = rl(ctrl)                                  # 2072 .. 2076
           index+=1
           if((index & 3) == 0): break

           if eocb: display(k, bytes(cipherblock).hex(), other_nibble)
       if eocb: display(k, bytes(cipherblock).hex(), other_nibble)
   if eocb: display(k, bytes(cipherblock).hex(), other_nibble)

   #print(f"total steps {len(moves)}")
   if eocb:
       assert f"{bytes(cipherblock).hex()}" == f"{eocb}"
       print(f"{bytes(cipherblock).hex()}")
       print(f"{eocb}")
       print(f"{cb.hex()}")
   return cipherblock

tv = ((unhexlify("840a8a82"), unhexlify("164001242c09892a"), "52ffec68684dc5de"),
      (unhexlify("4202c680"), unhexlify("ed770b7518dda32f"), "d93bc73924c3efdb"),
      (unhexlify("8a82c489"), unhexlify("d5fe5f51d450c1da"), "31139b15e04f1e29"),
      (unhexlify("96d0a1e1"), unhexlify("a272792b960e18e1"), "e16608f7dafd2ca0"),
      (unhexlify("80c14183"), unhexlify("50c7f3128eac6912"), "9d838ee1ba6fa5e3"),
      (unhexlify("83c3c281"), unhexlify("7f9229a278cf7d22"), "bb533563c481b9d1"),
      (unhexlify("e1d39022"), unhexlify("d86b1931fd75a760"), "ec2a28e23c316b24"),
      (unhexlify("c2810083"), unhexlify("7aab90caf1421b42"), "466fdd89bc0c5703")
)

for nscw, cb, eocb in tv:
    moves = []
    cmts = []
    ncb = sbt(nscw, cb, eocb)
    #time.sleep(2)

for i in range(200):
    ncb = sbt(ncb[4:8], ncb)
for i in range(4):
    print(f"cstats[{i}]: {set(cstats[i])}")
