// run with gcc -Wall -g -o raw ../sbt.c raw.c && ./raw
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <sys/random.h>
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

int main(void) {
  sbt_ctx ctx;
  uint8_t __attribute__((nonstring)) key[15]="\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01";

  for(int n = 0; n<99999000;n++) {
    uint8_t nonce[5]={2, 1, 13, 12, 11};
    //uint16_t dptr = 0;
    //for(int i = 5; i>0; i--, dptr++) {
    //    getrandom(&tmp,1,0);
    //    tmp = (nonce[dptr] ^ tmp) & 0xf;
    //    tmp = tmp + 1;
    //    nonce[dptr] = tmp;
    //    //printf("%c", 0x40|tmp);
    //}
    //printf(" ");
    sbt_set_key(&ctx, nonce,key);

    //copy result of parametric_entry to nonce
    memcpy(nonce, ctx.cipherblock, 5);

    int i;
    //const uint8_t tv[8]={ //0x32, 0x17, 0x27, 0x2a, 0x1d, 0x17, 0x1d, 0x0a };
    //                      0x3f, 0x3f, 0x29, 0x00, 0x11, 0x2b, 0x3d, 0x00 };
    ////                      0x3b, 0x0b, 0x15, 0x10, 0x37, 0x1a, 0x19, 0x19 };
    //for(i=0;i<8 && (tv[i]==(crypt_byte(0)&0x3f));i++);
    //if(i==8) dump(key,15,"k");

    for(i=0;i<8;i++) {
      fprintf(stderr, "%02x", sbt_crypt_byte(&ctx, 0)&0x3f);
    }
    fprintf(stderr,"\n");
    //dump(key,15," key");
    for(int i=0;i<15;i++){
      key[i]++;
      if(key[i] == 27) {
        key[i]=44;
        break;
      }
      if(key[i] == 47) {
        key[i]=48;
        break;
      }
      if(key[i]==58) {
        key[i]=1;
      } else {
        break;
      }
    }
  }

  return 0;
}
