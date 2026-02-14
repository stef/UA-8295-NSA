#!/usr/bin/env python3

from mcu import Operation, Microcontroller

display = []
trace = True
#getc = [ord(c) for c in reversed("5\n23\nC\nasdf\nasdf\n")]
getc = [ord(c) for c in reversed("5\n23\n42\n13\nY\n")]

def flush_display():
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
    0x1d27, 0x1d3c, 0x1d48, 0x1d60, 0x1e30, 0x1e46, 0x1e4e, 0x1e57,
    0x1e61, 0x1e8e, 0x1f2c, 0x1f36, 0x1f44, 0x1f4d, 0x1f4e, 0x1f64,
    0x1f6b, 0x1f6f, 0x1f80, 0x1f52, 0x1f8d, 0x1f90, 0x1fb1, 0x1fb3,
    0x1fb4, 0x1fca, 0x1f9f, 0x1fd0, 0x1fd7, 0x1fd9, 0x1fda, 0x1fde,
    0x1fe3, 0x1ff1, 0x1ff4, 0x1ff5, 0x2007, 0x2010, 0x201a, 0x201c,
    0x202e, 0x2036, 0x2039, 0x204e, 0x2052, 0x2058, 0x205d, 0x2063,
    0x2066, 0x2068, 0x2076, 0x2087, 0x20c1, 0x20cb, 0x20d2, 0x20d4,
    0x20db, 0x20e3, 0x20f9
}

mcu = Microcontroller()
def run(mcu, code, end):
    for i, b in enumerate(code):
        mcu.rom[i] = b
    ins = 0
    while mcu.pc != end:
        ins+=1
        op = Operation(mcu.rom[int(mcu.pc)])
        op.args = mcu.rom[int(mcu.pc + 1):int(mcu.pc + len(op))]

        #if int(mcu.pc) in pois:
        #    print(f"PC: {mcu.pc:04x} ", end='')
        #    print("                                                        ", end='');
        #    for i in range(23):
        #        if i>0 and i % 4==0: print(" ", end='')
        #        print(f"{mcu.mem._data[0x25+i]:02x}", end='')
        #    print()
        if trace:
            flush_display()
            print(f"{ins} {int(mcu.pc):04x}   {str(op):<30} | "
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
            if ins == 25647 - 287:
              print(f"asdf {mcu.mem[mcu.mem.r0]:02x}")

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
                    flush_display()
                    print("getc()")
                mcu.pc += len(op)
                #mcu.mem.a = ord(input('')[0])
                mcu.mem.a = getc.pop()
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
                    flush_display()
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
        flush_display()
        print("end, total insn", ins)
    return ins

with open('SBT.rom','rb') as fd:
    code = fd.read()

mcu.reset_ram()

# this is the 15 byte "key"
for i in range(15): mcu.rom[0x72d7+i] = 0x1

mcu.pc = 0x1aad
steps = run(mcu, code, 0x1ac9)

# the output is 8 bytes at 0x2d-0x34
print("result of sbt: ", end='')
for c in range(8):
    print(f"{mcu.mem[0x2d+c]:02x} ", end="")
