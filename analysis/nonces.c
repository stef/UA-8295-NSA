// run with gcc -Wall -g -o nonces ../sbt.c nonces.c && ./nonces
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include "../sbt.h"
#include <sys/random.h>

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

int main(void) {
  sbt_ctx ctx;

  uint8_t __attribute__((nonstring)) key[15]="\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01";

  uint8_t nonce[5][5]={{2, 1, 13, 12, 11},  // BAMLK
                       {8, 3, 1, 13, 13},   // HCAMM
                       {5, 7, 12, 12, 1},   // EGLLA
                       {12, 5, 5, 9, 3},    // LEEIC
                       {10, 4, 13, 14, 10}};// JDMNJ
  for(int n = 0; n<4;n++) {

    //uint16_t dptr = 0;
    //for(int i = 5; i>0; i--, dptr++) {
    //    getrandom(&tmp,1,0);
    //    tmp = (nonce[dptr] ^ tmp) & 0xf;
    //    tmp = tmp + 1;
    //    nonce[dptr] = tmp;
    //    //printf("%c", 0x40|tmp);
    //}
    //printf(" ");
    sbt_set_key(&ctx, nonce[n],key);

    //for(int i=0;i<5;i++) {
    //  fprintf(stderr, "%02x ", crypt_byte(nonce[n+1][i] -1) & 0xf);
    //}
    //for(int i=0;i<5;i++) {
    //  fprintf(stderr, "%02x ", ((nonce[n+1][i]-1) ^ crypt_byte(0)) & 0xf);
    //}
    fprintf(stderr, "cb ");
    for(int i=0;i<5;i++) {
      fprintf(stderr, "%02x ", sbt_crypt_byte(&ctx, 0) & 0xf);
    }
    fprintf(stderr,"\n");
    for(uint8_t x=16;x>0;x--) {
      fprintf(stderr, "%02x ", x);
      for(int i=0;i<5;i++) {
        fprintf(stderr, "%02x ",(uint8_t) ((nonce[n+1][i]-1) ^ (x-i))  & 0xf);
      }
      fprintf(stderr,"\n");
    }
    //for(int i=0;i<5;i++) {
    //  for(uint8_t x=16;x>0;x--) {
    //  fprintf(stderr, "%02x=%02x ", (uint8_t) (nonce[n+1][i]-1), crypt_byte(0) & 0xf);
    //}
    fprintf(stderr,"\n");
  }

  return 0;
}
