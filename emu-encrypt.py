#!/usr/bin/env python3

import sys, itertools
from mcu import Operation, Microcontroller

getc = [ord(c) for c in reversed("5\n23\n42\n13\nY\n")]

def putc(c):
    c = int(mcu.mem.a)
    if c & 0x80: # unescaping in case we come from putc_raw
        c &= 0x3f
        c = (0x40 | c ) if c<27 else c
    #print(f"putc({repr(chr(c))})")
    print(chr(c), end="")

mcu = Microcontroller()
def run(mcu, end, trace):
    isns = 0
    while mcu.pc not in end:
        isns+=1
        op = Operation(mcu.rom[int(mcu.pc)])
        op.args = mcu.rom[int(mcu.pc + 1):int(mcu.pc + len(op))]

        if trace:
            print(f"{isns:5} {int(mcu.pc):04x}   {str(op):<30} | "
                  f"{int(mcu.mem.a):02x} "
                  f"{int(mcu.mem.r0):02x} "
                  f"{int(mcu.mem.r1):02x} "
                  f"{int(mcu.mem.r2):02x} "
                  f"{int(mcu.mem.dptr):04x} "
                  f"{int(mcu.mem[0xd0]) & 0xfe:02x} "
                  f"{int(mcu.mem[0xd1]):02x} ", end='')
            for i in range(23):
                if i>0 and i % 4==0: print(" ", end='')
                print(f"{mcu.mem._data[0x25+i]:02x}", end='')
            print()

        if op.opcode == 0x12: # lcall
            if op.args == [0x03,0x7a]: # putc
                putc(mcu.mem.a)
                mcu.pc += len(op)
                continue
            elif op.args == [0x05,0x65]: # getc
                if trace:
                    print("getc()")
                mcu.pc += len(op)
                mcu.mem.a = getc.pop()
                continue
        if op.opcode == 0x2: # jmp
            if op.args == [0x03,0x7a]: # putc
                putc(mcu.mem.a)
                mcu._exec_34() # ret
                continue
            elif op.args == [0x05,0x65]: # getc
                if trace:
                    print("getc()")
                mcu.mem.a = getc.pop()
                mcu._exec_34() # ret
                continue

        # catch putc if not jmp/call
        if int(mcu.pc)==0x37a:
            putc(mcu.mem.a)
            mcu._exec_34() # ret
            continue

        mcu.next_cycle()
    if trace:
        print()
        print("end, total insn", isns)
    return isns

def usage(ret):
  print("sbt encrypt")
  print("\t-k=<15chars>\t\t - key, only A-Z0-9,.-")
  print("\t-n=<5chars>\t\t - previous nonce, only letters")
  print("\t-p=<text>\t\t - plaintext, only A-Z0-9,.-")
  exit(ret)

def is_valid_str(s):
  valid = set(c if isinstance(c,str) else chr(c) for c in itertools.chain(range(ord('A'), ord('Z')+1), range(ord('0'), ord('9')+1), [',', '.', '-', ' ']))
  return (set(s.upper()) - valid) == set()

prev_nonce="ABCDE"
plaintext="HELLO WORLD"
key="AAAAAAAAAAAAAAA"

for arg in sys.argv[1:]:
  if arg == '-h':
      usage(0)
  if arg.startswith("-k="):
    if not is_valid_str(arg[3:]) or len(arg[3:])!=15: usage(1)
    key=arg[3:].upper()
    continue
  if arg.startswith("-n="):
    if not arg[3:].isalpha() or len(arg[3:])!=5: usage(1)
    prev_nonce=arg[3:].upper()
    continue
  if arg.startswith("-p="):
    if not is_valid_str(arg[3:]): usage(1)
    plaintext=arg[3:].upper()
    continue

# reset
mcu.reset_ram()

# load rom image
with open('SBT.rom','rb') as fd:
    code = fd.read()
for i, b in enumerate(code):
   mcu.rom[i] = b

# init key
for i, c in enumerate(key): mcu.rom[0x72d7+i] = ord(c) & 0x3f
mcu.pc = 0x1aad
steps = run(mcu, [0x1ac9], False)
print()

mcu.pc = 0x1ba8 # we skip the query to print the output at 1aed
for i,c in enumerate(plaintext + "\xfe"):
   mcu.xmem[0x3000+i]=(ord(c) & 0x3f) if c!='\xfe' else 0xfe
mcu.mem[0x42]=0x30
mcu.mem[0x43]=0x00
mcu.mem.r5=1

mcu.mem[0x4a]=0x00
mcu.mem[0x4b]=0x00
mcu.mem[0x4c]=0x00

# previous nonce
for i,c in enumerate(prev_nonce):
   mcu.xmem[0x72d2+i]=ord(c) & 0x3f

steps = run(mcu, [0x1c25], False)
print()
