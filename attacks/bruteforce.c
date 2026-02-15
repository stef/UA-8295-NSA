// run with gcc -Wall -g -o bruteforce ../sbt.c bruteforce.c && ./bruteforce

#include "../sbt.h"
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

void dump(const uint8_t *p, const size_t len, const char* msg, ...) {
  va_list args;
  va_start(args, msg);
  vfprintf(stdout,msg, args);
  va_end(args);
  fprintf(stdout," ");
  for(size_t i=0;i<len;i++)
    fprintf(stdout,"%02x", p[i]);
  fprintf(stdout,"\n");
}

static int check(const uint8_t *ct, const size_t len, const int last, const uint8_t *cb) {
  const uint8_t validchars[0x40] = {
    0, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 0, 0, 0, 0, 0,
    1, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 1, 1, 1, 0,
    1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 0, 0, 0, 0, 0, 0};
  for(unsigned i=0;i<8 && i<len;i++) {
    uint8_t pt=(ct[i]^cb[i]) & 0x3f;
    if(!validchars[pt] && !(last && i>=len-2 && pt==0x1f)) return 0;
  }
  return 1;
}

void test_enc(void) {
  const uint8_t __attribute__((nonstring)) key[15]="\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01";
  uint8_t __attribute__((nonstring)) plaintext[11]="2PADDING..\xfe";
  uint8_t out[((sizeof(plaintext) / 3) + 1) * 6 + 6 + 1]={0};
  int i;
  for(i=0;plaintext[i]!=0xfe;i++) {
    plaintext[i]=(plaintext[i] & 0x3f);
  }
  //uint8_t prevcb0[5]={0xe6, 0x3c, 0x32, 0x65, 0x9a};
  uint8_t prevcb0[5]={0x24, 0x40, 0xe3, 0x5e, 0x2f};
  sbt_encrypt(plaintext, key, prevcb0, out);
  printf("%s\n",out);

  for(i=0;out[i]!=0xfe;i++) {
    out[i]=(out[i] & 0x3f);
  }
  sbt_decrypt(out, key);
}

int main(void) {
  // known test vector validation
  const uint8_t __attribute__((nonstring)) key[15]="\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01";
  const uint8_t __attribute__((nonstring)) tv[]="BAMLK GAFFJ EOBCP EEIMP CDAFP\xfe";
  uint8_t ctx[sizeof tv-1]={0};
  int i;
  for(i=0;tv[i]!=0xfe;i++) {
    ctx[i]=(tv[i] & 0x3f);
  }
  ctx[i]=tv[i];
  dump(ctx, sizeof ctx, "ct");
  sbt_decrypt(ctx, key);

  test_enc();
  // testing ct length 1..16, how it decrypts, due to the scrambling,
  // it gets always padded to multiples of 3 by appending 1 or 2 '_'
  //for(int i=1;i<17;i++) {
  //   uint8_t plaintext[17]="\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe\xfe";
  //   for(int j=0;j<i;j++) plaintext[j]=(j+1);
  //   uint8_t out[((i / 3) + 1) * 6 + 6 + 2];
  //   dump(plaintext, i+1, "pt");
  //   encrypt(plaintext, key, out);
  //   out[sizeof out -1] = 0;
  //   fprintf(stderr,"ct: %s\n", out);
  //   for(int j=0;out[j]!=0xfe;j++) {
  //     out[j]=(out[j] & 0x3f);
  //   }
  //   decrypt(out, key);
  //}
  //return 0;

  const uint8_t nonce[3]={2,1,0xd};
  const uint8_t ciphertext[] = {40, 49, 9, 4, 35, 58, 16, 49,
                                38, 36, 52, 33};
  unsigned long finds=0;
  for(unsigned long long candidate=0;candidate < (1UL<<32);candidate++) {
    if(candidate % (1UL<<24) == 0) {
      fprintf(stderr, "candidate %llx found so far: %ld\n", candidate, finds);
    }
    uint8_t state[8] = { 0xf5, 0xc0, 0x7a, 0x10, 0x8a, 0xaf, 0x17, 0xcf },
      msgkey[7] = {0x19, 0xbe, 0xa3, 0x03, 0x59, 0x51, 0xf5},
      cipherblock[8];

    uint8_t pt[sizeof ciphertext + 1]={0};

    //msgkey[0] = candidate & 0xff;
    msgkey[0] = candidate >> 24;
    msgkey[1] = candidate >> 16;
    msgkey[2] = candidate >> 8;
    msgkey[3] = candidate & 0xff;

    unsigned blockctr = 0;
    int found=1;
    do {
       sbt_core(state,msgkey,cipherblock);
       if(check(ciphertext + (blockctr*8), sizeof(ciphertext) - (8*blockctr), blockctr == sizeof(ciphertext)/8, cipherblock)==0) {
         found=0;
         break;
       }
       //dump(state, sizeof state, "state");
       //dump(msgkey, sizeof msgkey, "msgkey is valid");
       //state bfb7b6ef1a8c5090
       //msgkey f5c07a108aaf17
       for(unsigned i=0;i<8 && i < (sizeof(ciphertext) - (8*blockctr));i++) {
         uint8_t tmp = ((ciphertext[i+blockctr*8]^cipherblock[i]) & 0x3f);
         //fprintf(stderr, "%c", (tmp<32)?(0x40|tmp):tmp);
         pt[blockctr*8 + i]=(tmp<32)?(0x40|tmp):tmp;
       }
       if(blockctr==0) {
         memcpy(state + 5, nonce, 3);
       }
    } while(blockctr++ < sizeof(ciphertext)/8);
    if(found) {
      finds++;
      printf("%s", pt);
      dump(msgkey,7, " cv");
    }
  }
  fprintf(stderr, "total finds %ld\n", finds);
  return 0;
}
