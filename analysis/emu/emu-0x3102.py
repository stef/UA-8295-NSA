#!/usr/bin/env python3

from mcu import Operation, Microcontroller

display = []
trace = True
vm_trace = True
#getc = [ord(c) for c in reversed("5\n23\nC\nasdf\nasdf\n")]
getc = [ord(c) for c in reversed("5\n23\n42\n13\nY\n")]

def flush_display():
    global display
    if display == []: return
    if not (trace or vm_trace):
        print("display:", repr(''.join(display)))
    display = []

fns = {
    0x2d92: 'vm_swapAB',
    0x2e6f: 'vm_storeB@dptr-4',
    0x2d4c: 'vm_add',
    0x2d5c: 'vm_sub',
    0x2d6c: 'vm_umul',
    0x2dc8: 'vm_mul',
    0x2d7f: 'vm_udiv',
    0x2e7c: 'vm_storeB@dptr-4ThenSwapAB',
    0x2e82: 'vm_mov_b_imm',
    0x2e99: 'vm_mov_imm_a_and_store@0x7f40',
    0x3008: 'vm_fn1',
    0x2ff3: 'vm_fn2',
    0x306f: 'vm_fn3',
    0x2d9f: 'vm_abs',
    0x2f9f: 'getshort2vm_b',
    0x2f1c: 'print_int_vm_a',
    0x2f02: 'vm_print',
    0x2eb8: 'vm_jmp',
    0x2ea4: 'push_pc++',
    0x2ef8: 'pop_pc',
    0x2ec8: 'vm_jz',
    0x2ecf: 'vm_jnz',
    0x2ed6: 'vm_jns',
    0x2edd: 'vm_js'}

mcu = Microcontroller()
def run(mcu, code, end):
    for i, b in enumerate(code):
        mcu.rom[i] = b
    i = 0
    while mcu.pc != end:
        i+=1
        op = Operation(mcu.rom[int(mcu.pc)])
        op.args = mcu.rom[int(mcu.pc + 1):int(mcu.pc + len(op))]
        if vm_trace and int(mcu.pc) in fns:
            #flush_display()
            vm_op = fns[int(mcu.pc)]
            vm_addr = int(mcu.mem[0x32]) << 8 | int(mcu.mem[0x33])
            print(f"\033[92mv {vm_addr-1:04x}   {vm_op}", end="")
            if vm_op in {"vm_add", "vm_sub", "vm_mul", "vm_udiv", "vm_umul", "vm_swapAB"}:
                a = (int(mcu.mem[0x2a]) << 24 | int(mcu.mem[0x2b]) << 16 | int(mcu.mem[0x2c]) << 8 | int(mcu.mem[0x2d]))
                b = (int(mcu.mem[0x2e]) << 24 | int(mcu.mem[0x2f]) << 16 | int(mcu.mem[0x30]) << 8 | int(mcu.mem[0x31]))
                print(f"({a:08x}, {b:08x})", end="")
            elif vm_op in {"vm_abs", "vm_jns", 'vm_jmp', 'vm_jz', 'vm_jnz', 'vm_jns', 'vm_js'}:
                b = (int(mcu.mem[0x2e]) << 24 | int(mcu.mem[0x2f]) << 16 | int(mcu.mem[0x30]) << 8 | int(mcu.mem[0x31]))
                print(f"({b:08x})", end="")
            elif vm_op in {"vm_storeB@dptr-4", 'vm_storeB@dptr-4ThenSwapAB'}:
                b = (int(mcu.mem[0x2e]) << 24 | int(mcu.mem[0x2f]) << 16 | int(mcu.mem[0x30]) << 8 | int(mcu.mem[0x31]))
                print(f"({int(mcu.mem.dptr)-4:04x}, {b:08x})", end="")
            elif vm_op in {"vm_mov_imm_a_and_store@0x7f40", "vm_mov_b_imm"}:
                tmp = (int(mcu.rom[vm_addr]) << 24 | int(mcu.rom[vm_addr+1]) << 16 | int(mcu.rom[vm_addr+2]) << 8 | int(mcu.rom[vm_addr+3]))
                print(f"({tmp:08x})", end="")
            elif vm_op == "vm_print":
                txt = []
                idx = 0
                while not (mcu.rom[vm_addr+idx] & 0x80):
                    txt.append(chr(mcu.rom[vm_addr+idx]))
                    idx+=1
                txt.append(chr(mcu.rom[vm_addr+idx] & 0x7f))
                print(f"({repr(''.join(txt))})", end="")
            print("\033[00m")

        if vm_trace:
            if int(mcu.pc) == 0x2ce9:
                flush_display()
                print("loading 0x2e from offset:", hex(int(mcu.mem.a)), end='\n' if trace else ' ')
            elif int(mcu.pc) == 0x2cfb:
                flush_display()
                print("value", hex(int(mcu.mem[0x2e]) << 24 | int(mcu.mem[0x2f]) << 16 | int(mcu.mem[0x30]) << 8 | int(mcu.mem[0x31])))

        if trace:
            flush_display()
            a = (int(mcu.mem[0x2a]) << 24 | int(mcu.mem[0x2b]) << 16 | int(mcu.mem[0x2c]) << 8 | int(mcu.mem[0x2d]))
            b = (int(mcu.mem[0x2e]) << 24 | int(mcu.mem[0x2f]) << 16 | int(mcu.mem[0x30]) << 8 | int(mcu.mem[0x31]))
            print(f"i {int(mcu.pc):04x}   {str(op):<30} | "
                  f"{int(mcu.mem.a):02x} "
                  f"{int(mcu.mem.r0):02x} "
                  f"{int(mcu.mem.r1):02x} "
                  f"{int(mcu.mem.r2):02x} "
                  f"{int(mcu.mem.dptr):04x} "
                  f"{int(mcu.mem[0xd0]) & 0xfe:02x} "
                  f"{int(mcu.mem[0xd1]):02x} "
                  f"{a:08x} {b:08x}")
            if i == 25647 - 287:
              print(f"asdf {mcu.mem[mcu.mem.r0]:02x}")

        if op.opcode == 0x12: # lcall
            if op.args == [0x03,0x7a]: # putc
                if trace:
                    print(f"putc({repr(chr(int(mcu.mem.a)))})")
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
                    print(f"putc({repr(chr(int(mcu.mem.a)))})")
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
        mcu.next_cycle()
    if trace:
        flush_display()
        print("end, total insn", i)
    return i

with open('SBT.rom','rb') as fd:
    code = fd.read()

mcu.reset_ram()

mcu.mem[0x25] = 0
mcu.mem[0x2a] = 64
mcu.mem[0x2b] = 0
mcu.mem[0x2c] = 127
mcu.mem[0x2d] = 0
mcu.mem[0x2e] = 0
mcu.mem[0x2f] = 0
mcu.mem[0x30] = 0
mcu.mem[0x31] = 0

mcu.xmem[0x7f00] = 0xde
mcu.xmem[0x7f01] = 0xad
mcu.xmem[0x7f02] = 0xbe
mcu.xmem[0x7f03] = 0xef

mcu.xmem[0x7f04] = 0x13
mcu.xmem[0x7f05] = 0x37
mcu.xmem[0x7f06] = 0xc0
mcu.xmem[0x7f07] = 0xde

mcu.xmem[0x7f08] = 0xac
mcu.xmem[0x7f09] = 0xad
mcu.xmem[0x7f0a] = 0xea
mcu.xmem[0x7f0b] = 0xdb

mcu.xmem[0x7f0c] = 0xc0
mcu.xmem[0x7f0d] = 0x01
mcu.xmem[0x7f0e] = 0xba
mcu.xmem[0x7f0f] = 0xbe

mcu.xmem[0x7f1c] = 0x1c
mcu.xmem[0x7f1d] = 0x7f
mcu.xmem[0x7f1e] = 0x7f
mcu.xmem[0x7f1f] = 0x1c

mcu.xmem[0x7f30] = 0x30
mcu.xmem[0x7f31] = 0x7f
mcu.xmem[0x7f32] = 0x7f
mcu.xmem[0x7f33] = 0x30

mcu.xmem[0x7f34] = 0x34
mcu.xmem[0x7f35] = 0x7f
mcu.xmem[0x7f36] = 0x7f
mcu.xmem[0x7f37] = 0x34

mcu.xmem[0x7f38] = 0x38
mcu.xmem[0x7f39] = 0x7f
mcu.xmem[0x7f3a] = 0x7f
mcu.xmem[0x7f3b] = 0x38

mcu.xmem[0x7f3c] = 0x3c
mcu.xmem[0x7f3d] = 0x7f
mcu.xmem[0x7f3e] = 0x7f
mcu.xmem[0x7f3f] = 0x3c

mcu.pc = 0x3102

#steps = run(mcu, code, 0x3134)
steps = run(mcu, code, 0x64f)
#print("r6:", hex(int(mcu.mem.r6)))
