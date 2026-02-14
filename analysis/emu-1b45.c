#include <stdio.h>
#include <stdint.h>
#include <string.h>

//#define TRACE(pc) printf("%s %04x %02x %02x %02x %02x ", pc, dptr, tmp, r0, r2, r3); for(int i=0;i<3;i++) printf("%02x", intmem4abc[i]); printf("\n");
#define TRACE(pc)

void fn1b45(uint8_t *input, uint8_t* intmem4abc, uint8_t *output) {
  uint8_t r6=0, tmp, r2, r3;
  uint8_t tbit, CY;
  uint16_t dptr=0x3006, optr=0;
  // dptr = INTMEM[42:43] + 6;
  do {
    uint8_t r0 = 0x4a;
    for(r2 = 5; r2>0; r2--) {
      tmp = input[dptr-0x3006];              // 1b58
      CY=tmp<0xfe;                   // set carry due to CJNE at 1b59
      if(tmp!=0xfe) dptr++;
      TRACE("1b5f");
      tmp--; // 1b5f dec a
      // this is all a bit sketchy
      TRACE("1b60");
      tmp = (tmp << 4) | (tmp >> 4); // 1b60 swap a
      for(r3 = 4;r3>0;r3--) {
        TRACE("1b61");
        // 1b61 rlc a
        tbit=CY;
        CY=tmp & 0x80;
        tmp=(tmp<<1) | tbit;
        TRACE("1b62");
        // 1b62 xchg A, INTMEM[r0]
        uint8_t tmp1 = tmp;
        tmp=intmem4abc[r0-0x4a];
        intmem4abc[r0-0x4a]=tmp1;
        TRACE("1b63");
        // 1b63 rrc a
        tbit = CY;
        CY = tmp & 1;
        tmp = tbit | (tmp >> 1);
        TRACE("1b64");
        // 1b64 xchg a, intmem[r0]
        tmp1 = tmp;
        tmp=intmem4abc[r0-0x4a];
        intmem4abc[r0-0x4a]=tmp1;
        // sketchyness over
        r0++;
        CY=r0<0x4d;
        if(r0==0x4d) r0=0x4a;
      }
    }
    for(r0 = 0x4a;r0!=0x4d;r0++) {
      TRACE("1b71");
      tmp = intmem4abc[r0-0x4a]; // 1b71
      CY=r0<0x4c;
      if(r0==0x4c) {
        TRACE("1b75");
        // 1b75 rrc a
        tbit=CY;
        CY=tmp&1;
        tmp = (tbit << 7) | (tmp >> 1);
      }

      TRACE("1b76");
      // 1b76 rrc a
      tbit=CY;
      CY=tmp&1;
      tmp = (tbit << 7) | (tmp >> 1);

      //tmp = crypt_byte(tmp);
      //printf("call crypt(%02x)\n", tmp);

      //tmp &= 0x3f; // 1b7a
      //putc(tmp); // really putc_maybe_print()
      output[optr++]=tmp;
    }
    ++r6;
    //if(((r6 & 3)==0) && (r5!=0)) get_keypress(); // r5 == skip_print
  // 1b91..
  } while (input[dptr++-0x3006]!=0xfe && input[dptr-0x3006]!=' ' && input[dptr-0x3006]!=0xfe);
}

int main(void) {
  uint8_t intmem4abc[3]="\x0\x0\x0";
  uint8_t output[12]={0};
  fn1b45((uint8_t*)"GAFFJ EDBCP\xfe", intmem4abc, output);
  return 0;
}
