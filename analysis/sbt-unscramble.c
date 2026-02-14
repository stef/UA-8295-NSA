// run with gcc -Wall -g -o sbt sbt.c && ./sbt
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

typedef uint8_t bool;

#define TRACE(pc) if(trace) {                                        \
  printf("PC: %04x ", pc);                                           \
  printf("                                                        ");\
  for(int iter=0;iter<8;iter++) {                                    \
    if(iter>0 && iter%4==0)                                          \
      printf(" ");                                                   \
    printf("%02x", INTMEM[0x25+iter]); }                             \
  printf(" ");                                                       \
  for(int iter=0;iter<8;iter++) {                                    \
    if(iter>0 && iter%4==0)                                          \
      printf(" ");                                                   \
    printf("%02x", cipherblock[iter]); }                             \
  printf(" ");                                                       \
  for(int iter=0;iter<7;iter++) {                                    \
    if(iter>0 && iter%4==0)                                          \
      printf(" ");                                                   \
    printf("%02x", ctrlvar[iter]); }                                 \
  printf("\n");}
// comment this if you want tracing
#undef TRACE
#define TRACE(pc) ;

#define BIT(B,n) ((INTMEM[B] >> n) & 1)
#define BITv(B,n) ((B >> n) & 1)
#define BYTE(B7,B6,B5,B4,B3,B2,B1,B0) ((B7 << 7) | (B6 << 6) | (B5 << 5) | (B4 << 4) | (B3 << 3) | (B2 << 2) | (B1 << 1) | B0)

static uint8_t assign_bit(const uint8_t dst, const int bit, const int pos) {
  return (dst & ~(1U << pos)) | (bit << pos);
}

static uint8_t rrc(const uint8_t val, const uint8_t cf_in, uint8_t *cf_out) {
  *cf_out = val & 1;
  return (cf_in << 7) | (val >> 1);
}

void dump(const uint8_t *p, const size_t len, const char* msg, ...) {
  va_list args;
  va_start(args, msg);
  vfprintf(stderr,msg, args);
  va_end(args);
  fprintf(stderr," ");
  for(size_t i=0;i<len;i++)
    fprintf(stderr,"%02x", p[i]);
  fprintf(stderr,"\n");
}

void unscramble(uint8_t *ct) {
  uint8_t tmp, r2, r3;
  uint8_t tbit, CY;
  int dptr = 0;
  dptr = 6; // skip first block which is a nonce
  // see scramble.py for how the bits of *dptr and *intmem[4a..4c] are processed before output
  // unscrambles bits
  uint8_t buf[3];
  do {
    uint8_t r0 = 0;
    for(r2 = 5; r2>0; r2--) {
      tmp = ct[dptr];            // 1b58
      CY=tmp<0xfe;               // set carry due to CJNE at 1b59
      if(tmp!=0xfe) dptr++;
      tmp--; // 1b5f dec a
      tmp = (tmp << 4) | (tmp >> 4); // 1b60 swap a
      for(r3 = 4;r3>0;r3--) {
        // 1b61 rlc a
        tbit=CY;
        CY=tmp & 0x80;
        tmp=(tmp<<1) | tbit;
        // 1b62 xchg A, INTMEM[r0]
        uint8_t tmp1 = tmp;
        tmp=buf[r0];
        buf[r0]=tmp1;
        // 1b63 rrc a
        tbit = CY;
        CY = tmp & 1;
        tmp = tbit | (tmp >> 1);
        // 1b64 xchg a, intmem[r0]
        tmp1 = tmp;
        tmp=buf[r0];
        buf[r0]=tmp1;
        r0++;
        CY=r0<3;
        if(r0==3) r0=0;
      }
    }
    for(r0 = 0;r0!=3;r0++) {
      tmp = buf[r0]; // 1b71
      CY=r0<2;
      if(r0==2) {
        // 1b75 rrc a
        tbit=CY;
        CY=tmp&1;
        tmp = (tbit << 7) | (tmp >> 1);
      }

      // 1b76 rrc a
      tbit=CY;
      CY=tmp&1;
      tmp = (tbit << 7) | (tmp >> 1);
      tmp &= 0x3f; // 1b7a
      printf("%02x", tmp);
    }
  } while (ct[dptr++]!=0xfe && ct[dptr]!=' ' && ct[dptr]!=0xfe);
  printf("\n");
}

int main(void) {
  // navelpluis
  const uint8_t ct[]="LEEIC BIIKY DBCFE DPKLB ECILE\xfe";
                     //"JDMNJ AEJHP CPBLO JPJDD BEDNG\xfe"
  // hello world
  //const uint8_t ct[]="BAMLK GAFFJ EOBCP EEIMP CDAFP\xfe";
  //const uint8_t ct[]="HMBGL MMAEG OILPM LBCHE NCAFJ\xfe";
  //const uint8_t ct[]="HMMHI EAPIO OGBBI HLOPI GGIEK\xfe";
  // other msg
  uint8_t ctx[sizeof ct-1]={0};
  int i;
  for(i=0;ct[i]!=0xfe;i++) {
    ctx[i]=(ct[i] & 0x3f);
  }
  ctx[i]=ct[i];
  unscramble(ctx);

  return 0;
}
