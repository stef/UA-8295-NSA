#!/usr/bin/env python3
import sys, os
from subprocess import PIPE, STDOUT, Popen

trace = True
vm_trace = True

getc = [ord(c) for c in reversed("5\n23\n42\n13\nY\n")]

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

def split_by_n(obj, n):
  # src https://stackoverflow.com/questions/9475241/split-string-every-nth-character
  return [obj[i:i+n] for i in range(0, len(obj), n)]

display = []
def flush_display():
    global display
    if display == []: return
    if not (trace or vm_trace):
        print("display:", repr(''.join(display)))
    display = []

class MEM:
  def __init__(self, mcu, getter, setter):
    self.mcu = mcu
    self.getter = getter
    self.setter = setter

  def __setitem__(self, addr, value):
    self.mcu.send(f"{self.setter} 0x{addr:x} 0x{value:x}\n".encode("utf8"))

  def __getitem__(self, addr):
    if isinstance(addr,slice):
        if addr.step:
          raise ValueError("step not supported for slicing mem")
        if not addr.stop: addr.stop = addr.start + 1
        size = addr.stop - addr.start

        # send cmd
        msg = f"{self.getter} 0x{addr.start:02x} 0x{size:02x}\n".encode("utf8")
        return bytes([int(x,16)
                    for line in self.mcu.send(msg,int(((size-1)/16)+1)*72)
                    for x in line[6:53].split()])

    msg = f"{self.getter} 0x{addr:02x} 1\n".encode("utf8")
    return int(self.mcu.send(msg,72)[0][6:53].split()[0],16)

class EMU:
  def __init__(self):
    self.mem  = MEM(self,"di", "wi")
    self.xmem = MEM(self,"de", "we")
    self.rom  = MEM(self,"dp", "wp")
    self.p = Popen(['emu8051/src/cli/emu8051-cli', '-q', '1', 'ROM.hex'],
              stdin=PIPE, stdout=PIPE, stderr=STDOUT, bufsize=0)
    _, x = self.read(3) # skip initial prompt
    self.regs = self.get_regs()

  def read(self, toread):
      res = []
      cur = 0
      while(cur<toread):
          #print(sum(len(e) for e in res),toread)
          buf = os.read(self.p.stdout.fileno(), toread - cur)
          if not buf: # EOF
              print('eof')
              break
          else:
              #print(len(buf), repr(buf))
              res.append(buf)
          cur = sum(len(e) for e in res)
      return sum(len(e) for e in res), [l.strip() for l in b''.join(res).decode('utf8').split('\n')]

  def send(self, msg, expected=None):
      #print("sending", msg)
      self.p.stdin.write(msg)
      size, buf = self.read(len(msg))
      if size!=len(msg):
          buf = ''.join(buf)
          print('meh', len(buf), repr(buf))
          raise ValueError

      if expected:
         # read hexdump
         msize, m = self.read(expected)
         if msize != expected:
               buf = ''.join(m)
               print('meh dumpmem', expected, msize, repr(m))
               raise ValueError

      size, buf = self.read(3)
      if size!=3:
          buf = ''.join(buf)
          print('meh prompt', len(buf), repr(buf))
          raise ValueError
      #print('sent')

      if expected:
        return m

  @property
  def a(self):
      return self.regs['ACC']

  @a.setter
  def a(self, value):
    self.send((f"wr a 0x{value:02x}\n").encode("utf8"))
    self.regs['ACC'] = value

  @property
  def dptr(self):
      return self.regs['DPTR']

  @dptr.setter
  def dptr(self, value):
    self.send((f"wr dptr 0x{value:04x}\n").encode("utf8"))
    self.regs['DPTR'] = value

  @property
  def pc(self):
    return self.regs['PC']

  @pc.setter
  def pc(self, value):
    self.send((f"wr pc 0x{value:04x}\n").encode("utf8"))
    self.regs['PC'] = value

  @property
  def sp(self):
    return self.regs['SP']

  @sp.setter
  def sp(self, value):
    self.send((f"wr sp 0x{value:04x}\n").encode("utf8"))
    self.regs['SP'] = value

  @property
  def r0(self):
    return self.regs['R0']

  @r0.setter
  def r0(self, value):
    self.send((f"wr r0 0x{value:04x}\n").encode("utf8"))
    self.regs['R0'] = value

  @property
  def r1(self):
    return self.regs['R1']

  @r1.setter
  def r1(self, value):
    self.send((f"wr r1 0x{value:04x}\n").encode("utf8"))
    self.regs['R1'] = value

  @property
  def r2(self):
    return self.regs['R2']

  @r2.setter
  def r2(self, value):
    self.send((f"wr r2 0x{value:04x}\n").encode("utf8"))
    self.regs['R2'] = value

  def disasm_pc(self):
     msg = (f"u 0x{self.pc:04x} 1\n").encode("utf8")
     self.p.stdin.write(msg)
     size, buf = self.read(len(msg))
     if size!=len(msg):
         buf = ''.join(buf)
         print('meh', len(buf), repr(buf))
         raise ValueError

     m = self.p.stdout.readline().strip().decode('utf8')

     size, buf = self.read(3)
     if size!=3:
         buf = ''.join(buf)
         print('meh prompt', len(buf), repr(buf))
         raise ValueError

     addr, asm, op = m.split("  ",2)
     return int(addr,16), tuple(int(x,16) for x in asm.split()), ' '.join(op.split())

  def get_regs(self):
      # send cmd
      msg = b'dr\n'
      b = self.send(b'dr\n',590)
      if b[0] != '-' * 70: return
      res = {}
      for r, v in (zip(b[1].split('|')+b[4].split('|'), b[2].split('|')+b[5].split('|'))):
          r = r.strip()
          v = v.strip()
          if (r,v) == ('',''): continue
          if not r.startswith("PSW:"): res[r] = int(v,16)
          else: res['CY']=int(v[0])
      return res

  def next_cycle(self):
    self.send(b"s\n")
    self.regs = self.get_regs()

  def quit(self):
    self.send(b"q\n")
    return self.p.wait()

  def ret(self):
     self.pc = (mcu.mem[(mcu.sp)] << 8) | mcu.mem[mcu.sp - 1]
     self.sp -= 2

def run(mcu, end_addr):
    i = 0
    while mcu.pc != end_addr:
        i+=1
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
                print(f"({int(mcu.dptr)-4:04x}, {b:08x}", end="")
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
                print("loading 0x2e from offset:", hex(int(mcu.a)), end='\n' if trace else ' ')
            elif int(mcu.pc) == 0x2cfb:
                flush_display()
                print("value", hex(int(mcu.mem[0x2e]) << 24 | int(mcu.mem[0x2f]) << 16 | int(mcu.mem[0x30]) << 8 | int(mcu.mem[0x31])))

        #op = Operation(mcu.rom[int(mcu.pc)])
        #op.args = mcu.rom[int(mcu.pc + 1):int(mcu.pc + len(op))]
        pc, asm, op = mcu.disasm_pc()
        if trace:
            flush_display()
            a = (int(mcu.mem[0x2a]) << 24 | int(mcu.mem[0x2b]) << 16 | int(mcu.mem[0x2c]) << 8 | int(mcu.mem[0x2d]))
            b = (int(mcu.mem[0x2e]) << 24 | int(mcu.mem[0x2f]) << 16 | int(mcu.mem[0x30]) << 8 | int(mcu.mem[0x31]))
            print(f"i {int(mcu.pc):04x}   {str(op):<30} | "
                  f"{int(mcu.a):02x} "
                  f"{int(mcu.r0):02x} "
                  f"{int(mcu.r1):02x} "
                  f"{int(mcu.r2):02x} "
                  f"{int(mcu.dptr):04x} "
                  f"{int(mcu.mem[0xd0]) & 0xfe:02x} "
                  f"{int(mcu.mem[0xd1]):02x} "
                  f"{a:08x} {b:08x}")
            if i == 25665:
              print(f"{mcu.mem[mcu.r0]:02x}")

        if asm[0] == 0x12: # lcall
            if asm[1:] == (0x03,0x7a): # putc
                if trace:
                    print(f"putc({repr(chr(int(mcu.a)))})")
                mcu.pc += len(asm)
                #print(f"{chr(int(mcu.a))}", end='')
                display.append(chr(int(mcu.a)))
                continue
            elif asm[1:] == (0x05,0x65): # getc
                if trace:
                    flush_display()
                    print("getc()")
                mcu.pc += len(asm)
                #mcu.a = ord(input('')[0])
                mcu.a = getc.pop()
                continue
        elif asm[0] == 0x2: # jmp
            if asm[1:] == (0x03,0x7a): # putc
                if trace:
                    print(f"putc({repr(chr(int(mcu.a)))})")
                #print(f"{chr(int(mcu.a))}", end='')
                display.append(chr(int(mcu.a)))
                mcu.ret() # ret
                continue
            elif asm[1:] == (0x05,0x65): # getc
                if trace:
                    flush_display()
                    print("getc()")
                #mcu.a = ord(input('')[0])
                mcu.a = getc.pop()
                mcu.ret() # ret
                continue
        mcu.next_cycle()
    if trace:
        flush_display()
        print("end, total insn", i)
    return i

mcu = EMU()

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
steps = run(mcu, 0x64f)
