// run with gcc -Wall -g -o sbt ../sbt.c sbt.c && ./sbt
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include "../sbt.h"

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

//static void key_id(sbt_ctx *ctx) {
//  printf("key_id: ");
//  for(int i=7;i>0;i-=2) {
//    putchar((((ctx->cipherblock[i]>>4^ctx->cipherblock[i-1]) & 0xf) | 0x40) + 1);
//  }
//  printf("\n");
//}

int main(void) {
  //uint8_t fixed_fill[8] = { 0xf5, 0xc0, 0x7a, 0x10, 0x8a, 0xaf, 0x17, 0xcf };
  //memcpy(cipherblock, fixed_fill, 8); // 1cbf, 1cc4
  //memcpy(state, cipherblock, 8);
  //memcpy(ctrlvar, cipherblock, 7);
  //sbt();
  //dump(state, sizeof state, "state");
  //dump(ctrlvar, sizeof ctrlvar, "ctrlvar");
  //return 0;

  const uint8_t __attribute__((nonstring)) key[15]="\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01";
  // is not necessary - but nice to have
  //set_key(key);
  //key_id();

  //dump(cipherblock, sizeof cipherblock, "cipherblock");
  // navelpluis
  //const uint8_t ct[]="LEEIC BIIKY DBCFE DPKLB ECILE\xfe";
                     //"JDMNJ AEJHP CPBLO JPJDD BEDNG\xfe"
  // hello world
  //const uint8_t ct[]="BAMLK GAFFJ EOBCP EEIMP CDAFP\xfe";
  //const uint8_t ct[]="HMBGL MMAEG OILPM LBCHE NCAFJ\xfe";
  //const uint8_t ct[]="HMMHI EAPIO OGBBI HLOPI GGIEK\xfe";
  // other msg
  //const uint8_t ct[]="FBFDN MLBPE IJCFF DKDJB LFNNP DMCOM LBMKM GGOKL IJHCO JOEDE LFCCK PIHDP MMHCB DJGNE CGOCL NCAAB JJAIC GPJCH GHBNP FDKNA MGJHP NICPF\xfe";
  const uint8_t __attribute__((nonstring)) ct[]="GDMIG BGAMF HIGIK ACDGJ GGJOL\xfe";

  uint8_t ctx[sizeof ct-1]={0};
  int i;
  for(i=0;ct[i]!=0xfe;i++) {
    ctx[i]=(ct[i] & 0x3f);
  }
  ctx[i]=ct[i];
  //dump(ctx, sizeof ctx, "ctx");
  sbt_decrypt(ctx, key);
  printf("\n");

  //const uint8_t plaintext[]="HELLO WORLD\xfe";
  //uint8_t ptx[sizeof plaintext-1]={0};
  //uint8_t out[((sizeof(ptx) / 3) + 1) * 6 + 6 + 1]={0};
  //for(i=0;plaintext[i]!=0xfe;i++) {
  //  ptx[i]=(plaintext[i] & 0x3f);
  //}
  //ptx[i]=plaintext[i];
  //encrypt(ptx, key, out);
  //printf("%s\n",out);

  //uint8_t k2[15]="CRYPTOMUSEUMSBT";
  //for(int i=0;i<15;i++) k2[i]&=0x3f;
  //uint8_t pt[]="YOU GUYS ROCK. THIS IS SO MUCH FUN, THANK YOU -- S 2023-12-07\xfe";
  //uint8_t output[((sizeof(pt) / 3) + 1) * 6 + 6 + 1]={0};
  //for(i=0;pt[i]!=0xfe;i++) pt[i]&=0x3f;
  //encrypt(pt, key, output);
  //printf("%s\n",output);

  return 0;
}
