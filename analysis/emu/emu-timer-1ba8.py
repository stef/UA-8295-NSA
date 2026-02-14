#!/usr/bin/env python3

from mcu import Operation, Microcontroller

display = []
#getc = [ord(c) for c in reversed("5\n23\nC\nasdf\nasdf\n")]
getc = [ord(c) for c in reversed("5\n23\n42\n13\nY\n")]

def flush_display(trace):
    global display
    if display == []: return
    if not trace:
        print("display:", repr(''.join(display)))
    display = []

def putc(c):
    c = int(mcu.mem.a)
    if c & 0x80: # unescaping in case we come from putc_raw
        c = 0x40 | (c & 0x3f)
    print(f"putc({repr(chr(c))})")

pois = {
    0x1bae,
}

mcu = Microcontroller()
def run(mcu, end, trace):
    isns = 0
    while mcu.pc not in end:
        isns+=1
        op = Operation(mcu.rom[int(mcu.pc)])
        op.args = mcu.rom[int(mcu.pc + 1):int(mcu.pc + len(op))]

        if int(mcu.pc) in pois:
            print(f"{mcu.pc:04x} "
                  f"{int(mcu.mem.tl0):02x} "
                  , end='')
            #for i in range(3):
            #    if i>0 and i % 4==0: print(" ", end='')
            #    print(f"{mcu.mem._data[0x4a+i]:02x}", end='')
            print()
        if trace:
            flush_display(trace)
            print(f"{isns:5} {int(mcu.pc):04x}   {str(op):<30} | "
                  f"{int(mcu.mem.a):02x} "
                  f"{int(mcu.mem.r0):02x} "
                  f"{int(mcu.mem.r2):02x} "
                  f"{int(mcu.mem.r3):02x} "
                  f"{int(mcu.mem.r6):02x} "
                  f"{int(mcu.mem.dptr):04x} "
                  f"{int(mcu.mem[0xd0]) & 0xfe:02x} "
                  f"{int(mcu.mem[0xd1]):02x} ", end='')
            for i in range(3):
                if i>0 and i % 4==0: print(" ", end='')
                print(f"{mcu.mem._data[0x4a+i]:02x}", end='')
            print()

        if op.opcode == 0x12: # lcall
            if op.args == [0x03,0x7a]: # putc
                if trace:
                    putc(mcu.mem.a)
                mcu.pc += len(op)
                #print(f"{chr(int(mcu.mem.a))}", end='')
                display.append(chr(int(mcu.mem.a)))
                continue
            elif op.args == [0x05,0x65]: # getc
                if trace:
                    flush_display(trace)
                    print("getc()")
                mcu.pc += len(op)
                #mcu.mem.a = ord(input('')[0])
                mcu.mem.a = getc.pop()
                continue
            elif op.args == [0x1c,0xf5]: # call crypt_byte
                if trace:
                    print(f"crypt_byte({int(mcu.mem.a):02x})")
                print(f"crypt_byte({int(mcu.mem.a):02x})")
                mcu.pc += len(op)
                continue
            elif op.args == [0x1c,0x4f]: # call putc_maybe_print
                # just skip it.
                mcu.pc += len(op)
                continue
        if op.opcode == 0x2: # jmp
            if op.args == [0x03,0x7a]: # putc
                if trace:
                    putc(mcu.mem.a)
                #print(f"{chr(int(mcu.mem.a))}", end='')
                display.append(chr(int(mcu.mem.a)))
                mcu._exec_34() # ret
                continue
            elif op.args == [0x05,0x65]: # getc
                if trace:
                    flush_display(trace)
                    print("getc()")
                #mcu.mem.a = ord(input('')[0])
                mcu.mem.a = getc.pop()
                mcu._exec_34() # ret
                continue

        # catch putc if not jmp/call
        if int(mcu.pc)==0x37a:
            if trace:
                putc(mcu.mem.a)
            mcu._exec_34() # ret
            continue

        mcu.next_cycle()
    if trace:
        flush_display(trace)
        print("end, total insn", isns)
    return isns

# reset
mcu.reset_ram()

# load rom image
with open('SBT.rom','rb') as fd:
    code = fd.read()
for i, b in enumerate(code):
   mcu.rom[i] = b

# two timer config
# tmod th0  tl0 th1 th0 tcon
# 0x12 0x52             0x15
# 0x22 1    0   1   0   0x50
# tmod two nibbles, for t0 and t1
# lower two bits are mode
# mode 1: 16 bit timer
# mode 2: 8bit autoreload timer

mcu.mem.tmod = 0x12
mcu.mem.th0 = 0x52
mcu.mem.tcon = 0x15

mcu.pc = 0x1ba8 # we skip the query to print the output at 1aed
for i,c in enumerate("ABCDE"):
   mcu.xmem[0x72d2+i]=ord(c)

steps = run(mcu, [0x1bba], False)
