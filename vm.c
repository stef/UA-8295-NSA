#include <stdint.h>

uint8_t EXTMEM[65536] = {0};

uint16_t vm_pc;  // stored at INTMEM[32..33]
uint32_t vm_b; // stored at INTMEM[2a..2d]
uint32_t vm_a; // stored at INTMEM[2e..31]
uint8_t vm_dptr; // originally points into extmem[0x7f00-0x7f40]
                 // now only indexes x7f_ints
struct vm_flags { // stored at INTMEM[0x25]
    int sign:1;
    int zero:1;
    int carry:1;
    int pad:5;
}

// ops
// 0x80    vm_ret
// if op & 0x80
//    if op == 0x80: quit
//    else: lookuptable[op << 1]()
// else:
//    lookuptable[(op  >> 3) & 0x1e]()

// hw regs
// 0x7f00 - 0x7f40 16 * int32_t, or 4 byte fixed points
int32_t x7f_ints[16];

void vm_swapAB(void) {
   uint32_t tmp = vm_a;
   vm_a = vm_b;
   vm_b = tmp;
}

void vm_storeb@dptr(void) {
   // should only be called from ops without 0x80 bit set
   // otherwise dptr points into code not extmem 0x7fxx
   x7f_ints[vm_dptr]=vm_b;
}

void vm_overflow(bool carry) {
   vm_flags.carry |= carry; // 2db6..2dba
   vm_flags.zero = vm_b == 0; // 2dbc..2dc5
}

void vm_add(void) {
   vm_b+=vm_a;
   vm_overflow(vm_a > vm_b);
}

void vm_sub(void) {
   vm_b-=vm_a;
   vm_overflow(vm_a > vm_b);
}

void vm_abs(void) {
   if(vm_b<0) {
      vm_b = 0 - vm_b;
      vm_flags.sign = 0;
   }
}

void vm_print(void) {
   while(EXTMEM[vm_pc++]!='#') putc(EXTMEM[vm_pc-1]);
}

void fn2faf(byte acc) {
   putc(acc);
   vm_flags.carry = 0;
   vm_a = 0;
   vm_b = 0;
   while(1) {
      uint8_t c = getc();
      if(c<'0' || c>'9') break;
      putc(c);
      vm_b*=10; // handle overflow
      vm_b+=c-0x30;
   }
   //if(c!=0x5f) {
   //   if(c!=0xd) return;
      //uint8_t sp = 0x55; what is this?
   //   printf("Give number OR");
   //}
}

void fn2f1c(void) {
   if(vm_flags.carry==0) {
      putc(' ');
   } else {
      putc('@');
   }
   vm_a = vm_b;
   vm_abs();
   if(vm_flags.sign) putc('-');
   if(vm_b & 0x8000000 /*2c < 0 */) { //2f3e..2f40
      ((uint16_t*)(&vm_b))++; // only increment the upper half
   }
   uint8_t cf = 0;
   for(uint8_t r2 = 0x10; r2 > 0; r2--) {
      
   }
}

void (*optable[])(void) = {
   vm_swapAB,
   vm_storeb@dptr,
   vm_add,
   vm_sub,
   //,,
   vm_storeb@dptrThenSwapAB,
   //,,,,,,,,,
   vm_abs,
   // ,,
   vm_print,
};

void vm(uint16_t entrypoint) {
   while(1) {
      uint8_t op;
      vm_pc = entrypoint;
      uint8_t insn = EXTMEM[vm_pc++];
      if(insn == 0x80) return;
      // this check for 0x80 is implementd as jbc acc.7
      // is acc.7 indeed & 0x80? msb0 or lsb0?
      if((insn & 0x80) == 0) {
         vm_dptr = insn & 0xf;
         vm_a = x7f_ints[vm_dptr]; // 2ce6..2cf8
         // the following limits the optable idx
         // to 30 entries max
         op = (insn >> 3) & 0x1e;
      } else {
         // clearing the top acc.7 bit because of jbc acc.7
         // then rotating insn left by one is like shifting 1
         op <<= 1; 
      }
      optable[op]();
   }
}
