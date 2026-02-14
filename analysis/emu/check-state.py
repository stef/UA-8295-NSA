#!/usr/bin/env python3

from mcu import Operation, Microcontroller

getc = [ord(c) for c in reversed("5\n23\n42\n13\nY\n")]

def putc(c):
    c = int(mcu.mem.a)
    if c & 0x80: # unescaping in case we come from putc_raw
        c = 0x40 | (c & 0x3f)
    #print(f"putc({repr(chr(c))})")
    print(chr(c), end="")

thingies = {
    0x1f52: "T0",
    0x1f94: "T1",
    0x1fde: "T2",
    0x2021: "T3",
    0x1f9f: "1!",
    0x1fca: "1.",
    0x2007: "2.",
    0x2010: "2!",
    0x204e: "3.",
    0x2052: "3!",
    0x1f80: "0.",
    0x1f52: "0!"
}

pois = {
    #0x1e7f,   # state1
    #0x1e61,   # state0
    0x1f2c,   # nscw1
    #0x1e5c,   # cv
    #0x1e8c,   # nscw0
    #*thingies.keys(),
    #0x1f38,    # nibble_swap_ctrl
    #0x1f41,    # cb[nsi>>1]
    #0x2072,    # cb
    0x2087,    # end of box perm
    #0x20cf, 0x2099, # cb
    #0x20f2, # cb
    #0x1cf7,
    #0x1b77,
    #0x1b42,
    #0x1b45,
}

mcu = Microcontroller()
def run(mcu, end, trace):
    isns = 0
    while mcu.pc not in end:
        isns+=1
        op = Operation(mcu.rom[int(mcu.pc)])
        op.args = mcu.rom[int(mcu.pc + 1):int(mcu.pc + len(op))]

        if int(mcu.pc) in pois:
            if int(mcu.pc) == 0x1e5c:
                print(f"cv: ", end='')
                for i in range(7):
                    print(f"{mcu.mem._data[0x35+i]:02x}", end='')
            elif int(mcu.pc) == 0x1e61:
                print(f"state0: ", end='')
                for i in range(8):
                    print(f"{mcu.xmem._data[0x7f41+i]:02x}", end='')
            elif int(mcu.pc) == 0x1e7f:
                print(f"state1: ", end='')
                for i in range(8):
                    print(f"{mcu.xmem._data[0x7f41+i]:02x}", end='')
            elif int(mcu.pc) == 0x1e8c:
                print(f"nscw0: ", end='')
                for i in range(4):
                    print(f"{mcu.mem._data[0x29+i]:02x}", end='')
            elif int(mcu.pc) == 0x1f2c:
                print(f"nscw1: ", end='')
                for i in range(4):
                    print(f"{mcu.mem._data[0x29+i]:02x}", end='')
                print("\ncb: ", end='')
                for i in range(8):
                    print(f"{mcu.mem._data[0x2d+i]:02x}", end='')
            elif int(mcu.pc) in thingies:
                print(f"thingy: {mcu.mem._data[0x27]:02x} {thingies[int(mcu.pc)]}", end='')
            elif int(mcu.pc) == 0x1f38:
                print(f"nibble_swap_ctrl: {mcu.mem._data[0x29]:02x}", end='')
            elif int(mcu.pc) == 0x1f41:
                x = (int(mcu.mem._data[0x28] + 0x5a) >> 1) | ((0xa5 < mcu.mem._data[0x28]) << 7)
                print(f"nsi: {x:02x} {mcu.mem._data[x]:02x}", end='')
            elif int(mcu.pc) == 0x2072:
                print("cb: ",end='')
                for i in range(8):
                    print(f"{mcu.mem._data[0x2d+i]:02x}", end='')
            elif int(mcu.pc) == 0x2087:
                print("eobp cb: ",end='')
                for i in range(8):
                    print(f"{mcu.mem._data[0x2d+i]:02x}", end='')
            elif int(mcu.pc) == 0x2099:
                print("fbp cb: ",end='')
                for i in range(8):
                    print(f"{mcu.mem._data[0x2d+i]:02x}", end='')
            elif int(mcu.pc) == 0x20cf:
                print("ns cb: ",end='')
                for i in range(8):
                    print(f"{mcu.mem._data[0x2d+i]:02x}", end='')
            elif int(mcu.pc) == 0x20f2:
                print("sbox cb: ",end='')
                for i in range(8):
                    print(f"{mcu.mem._data[0x2d+i]:02x}", end='')
            print()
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
                #mcu.mem.a = ord(input('')[0])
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
                #mcu.mem.a = ord(input('')[0])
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

# reset
mcu.reset_ram()

# load rom image
with open('SBT.rom','rb') as fd:
    code = fd.read()
for i, b in enumerate(code):
   mcu.rom[i] = b

# init key
# this is the 15 byte "key" AAAAAAAAAAAAAAA
for i in range(15): mcu.rom[0x72d7+i] = 0x1

mcu.pc = 0x1af0 # we skip the query to print the output at 1aed
#for i,c in enumerate("BAMLK GAFFJ EDBCP\xfe"):
#for i,c in enumerate("HCAMM MBKJO DGCNC\xfe"):
for i,c in enumerate("LEEIC BIIKY DBCFE DPKLB ECILE\xfe"):
#for i,c in enumerate("JDMNJ AEJHP CPBLO JPJDD BEDNG\xfe"):
   mcu.xmem[0x3000+i]=(ord(c) & 0x3f) if c!='\xfe' else 0xfe
mcu.mem[0x42]=0x30
mcu.mem[0x43]=0x00
mcu.mem.r5=1

mcu.mem[0x4a]=0x00
mcu.mem[0x4b]=0x00
mcu.mem[0x4c]=0x00

steps = run(mcu, [0x20f9], False)
print

print("cipherblock ", end='')
for i in range(8):
    print(f"{mcu.mem._data[0x2d+i]:02x}", end='')
print()

print("ctrl_var    ", end='')
for i in range(7):
    print(f"{mcu.mem._data[0x35+i]:02x}", end='')
print()

print("state       ", end='')
for i in range(7):
    print(f"{mcu.xmem._data[0x7f41+i]:02x}", end='')
print()
