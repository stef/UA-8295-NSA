#!/usr/bin/env python3

from mcu import Operation, Microcontroller

display = []
trace = True

mcu = Microcontroller()
def run(mcu, code, end):
    for i, b in enumerate(code):
        mcu.rom[i] = b
    isns = 0
    while mcu.pc != end:
        isns+=1
        op = Operation(mcu.rom[int(mcu.pc)])
        op.args = mcu.rom[int(mcu.pc + 1):int(mcu.pc + len(op))]

        if trace:
            print(f"i {int(mcu.pc):04x}   {str(op):<30} | "
                  f"{int(mcu.mem.a):02x} "
                  f"{int(mcu.mem.r0):02x} "
                  f"{int(mcu.mem.r1):02x} "
                  f"{int(mcu.mem.r2):02x} "
                  f"{int(mcu.mem.dptr):04x} "
                  f"{int(mcu.mem[0xd0]) & 0xfe:02x} "
                  f"{int(mcu.mem[0xd1]):02x} ", end='')
            for i in range(10):
                if i>0 and i % 4==0: print(" ", end='')
                print(f"{mcu.mem._data[0x40+i]:02x}", end='')
            print()

        mcu.next_cycle()
    if trace:
        print("end, total insn", isns)
    return isns

with open('SBT.rom','rb') as fd:
    code = fd.read()

mcu.reset_ram()

# this is the 15 byte "key"
for i in range(10): mcu.mem[0x40+i] = i

mcu.pc = 0x2816
steps = run(mcu, code, 0x2862)
