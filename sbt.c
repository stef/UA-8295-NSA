#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <stdarg.h>
#include "sbt.h"

// Addresses
// 0x25 [8] copy of LFSR/cryptovariable
//     0x25 is set to 0x9c at the beginning of the mainloop.
// 0x2d [8] LFSR/crypto variable
// 0x35 [7] effective crypto variable
// 0x3f [1] index into cipherblock for next byte to xor with, 0x2c..0x34
// 0x7f41 [8] = cryptovariable/state
// 0x72d7 [15] crypto key - keyed in via keyboard

static const uint8_t SBOX[128] = {0xF4, 0xAF, 0x8A, 0xD1, 0x3B, 0x02, 0xE8, 0x20,
                                  0xCD, 0x65, 0x96, 0x1C, 0x47, 0xB3, 0x79, 0x5E,
                                  0x18, 0x8B, 0xE3, 0xAE, 0x7D, 0x4A, 0x94, 0xDF,
                                  0x69, 0x30, 0xBC, 0x56, 0xF5, 0x07, 0x21, 0xC2,
                                  0xBD, 0x72, 0x9C, 0x59, 0xAE, 0x17, 0xF3, 0x61,
                                  0x24, 0xC8, 0x40, 0xDF, 0xE6, 0x8A, 0x35, 0x0B,
                                  0x27, 0x4D, 0x56, 0xC8, 0x91, 0xB3, 0x70, 0x84,
                                  0xF5, 0xEF, 0xD2, 0xAE, 0x3A, 0x1C, 0x0B, 0x69,
                                  0x47, 0x9F, 0x80, 0x5C, 0x0A, 0x68, 0xA1, 0xEB,
                                  0xB9, 0x2D, 0x75, 0xF3, 0x1E, 0x32, 0xD6, 0xC4,
                                  0xB3, 0xAE, 0xED, 0x09, 0x91, 0xD4, 0x38, 0x26,
                                  0x6A, 0xC0, 0xFB, 0x75, 0x82, 0x5F, 0x4C, 0x17,
                                  0x59, 0x27, 0x16, 0x4D, 0xDB, 0xEF, 0x04, 0x9C,
                                  0xF0, 0xB8, 0x62, 0xCE, 0x3A, 0xA1, 0x73, 0x85,
                                  0x18, 0x5D, 0x47, 0x6E, 0xC5, 0xA0, 0x9B, 0xFA,
                                  0x32, 0xE3, 0x8C, 0x01, 0xDF, 0x74, 0x29, 0xB6};

#define BITv(B,n) ((B >> n) & 1)
#define BYTE(B7,B6,B5,B4,B3,B2,B1,B0) ((B7 << 7) | (B6 << 6) | (B5 << 5) | (B4 << 4) | (B3 << 3) | (B2 << 2) | (B1 << 1) | B0)

#ifdef DO_TRACE
#define TRACE(pc) if(trace) {                                        \
  printf("PC: %04x ", pc);                                           \
  for(int iter=0;iter<8;iter++) {                                    \
    if(iter>0 && iter%4==0)                                          \
      printf(" ");                                                   \
    printf("%02x", ctx->state[iter]); }                              \
  printf(" ");                                                       \
  for(int iter=0;iter<8;iter++) {                                    \
    if(iter>0 && iter%4==0)                                          \
      printf(" ");                                                   \
    printf("%02x", ctx->cipherblock[iter]); }                        \
  printf(" ");                                                       \
  for(int iter=0;iter<7;iter++) {                                    \
    if(iter>0 && iter%4==0)                                          \
      printf(" ");                                                   \
    printf("%02x", ctx->ctrlvar[iter]); }                            \
  printf("\n");}
#else
#define TRACE(pc) ;
#endif // DO_TRACE

static uint8_t assign_bit(const uint8_t dst, const int bit, const int pos) {
  return (dst & ~(1U << pos)) | (bit << pos);
}

static inline uint8_t map_sbox(const int i, const uint8_t in, const uint8_t hi_nibble) {
  return SBOX[(i*16) + (in & 0xf)] & (0xf << (4 * hi_nibble));
}

static inline uint8_t rrc(const uint8_t val, const uint8_t cf_in, uint8_t *cf_out) {
  *cf_out = val & 1;
  return (cf_in << 7) | (val >> 1);
}

void sbt_core(uint8_t state[8], uint8_t msgkey[7], uint8_t cipherblock[8]) { // fn_1d20
  // main function doing the dance called only from sbt_full() and sbt_short()
  // short: sbt(0x7f44, 0x30);
  // full:  sbt(0x7f41, 0x2d);

  uint8_t cf = 0;
  uint8_t tmp, tmp1;

  // step 1 - initial fill  - LFSR (1 + x^32 + x^63) 64 steps
  for(int i = 0; i<8; i++) {
    tmp = (state[0] ^ state[4]) >> 1 | (state[1] ^ state[5]) << 7;
    memmove(state,state+1, 7);
    state[7]=tmp;
  } // 1d3c

  // step 2 - fixed bit permutation
  cipherblock[0] = BYTE(BITv(state[4],4),BITv(state[1],5),BITv(state[3],1),BITv(state[7],6),BITv(state[0],5),BITv(state[6],0),BITv(state[5],7),BITv(state[2],3));
  cipherblock[1] = BYTE(BITv(state[3],2),BITv(state[0],7),BITv(state[7],1),BITv(state[1],0),BITv(state[6],3),BITv(state[4],5),BITv(state[5],4),BITv(state[2],0));
  cipherblock[2] = BYTE(BITv(state[7],5),BITv(state[3],3),BITv(state[1],3),BITv(state[5],1),BITv(state[0],3),BITv(state[2],4),BITv(state[6],2),BITv(state[4],1));
  cipherblock[3] = BYTE(BITv(state[5],5),BITv(state[3],0),BITv(state[0],1),BITv(state[4],3),BITv(state[1],6),BITv(state[6],7),BITv(state[2],2),BITv(state[7],3));
  cipherblock[4] = BYTE(BITv(state[2],5),BITv(state[6],4),BITv(state[4],7),BITv(state[0],6),BITv(state[5],6),BITv(state[7],7),BITv(state[3],5),BITv(state[1],2));
  cipherblock[5] = BYTE(BITv(state[6],5),BITv(state[4],2),BITv(state[3],6),BITv(state[5],2),BITv(state[1],7),BITv(state[2],6),BITv(state[7],4),BITv(state[0],2));
  cipherblock[6] = BYTE(BITv(state[5],0),BITv(state[7],2),BITv(state[1],4),BITv(state[3],4),BITv(state[4],6),BITv(state[6],1),BITv(state[0],0),BITv(state[2],1));
  cipherblock[7] = BYTE(BITv(state[6],6),BITv(state[0],4),BITv(state[1],1),BITv(state[7],0),BITv(state[3],7),BITv(state[2],7),BITv(state[4],0),BITv(state[5],3));

  // 1e30
  // main loop
  uint8_t msgkey_iter_ctrl = 0x9c; // 1e32
  for(int round = 0; round < 8; round++) {
    // update control variable
    for(int i=(msgkey_iter_ctrl & 0x80)?5:2;i!=0; i--) { // 1e35, 1e3b, 1e59
      // msgkey_iter_ctrl has this binary value: 10011100 so 4x2
      // and 4x5 iterations
      cf = BITv(msgkey[3],4); // 1e44
      for(int j=0; j<7; j++) {
        msgkey[j] = rrc(msgkey[j], cf, &cf); // 1e4a
      } // 1e4e
      msgkey[3] = assign_bit(msgkey[3],cf,3); // 1e57
    }
    // rotate msgkey_iter_ctrl left
    msgkey_iter_ctrl = msgkey_iter_ctrl << 1; // 1e5c .. 1e5f

    // 1e61 .. 1e8e
    uint8_t box_perm_ctrl_words[4];
    for(int i=0;i<4;i++) box_perm_ctrl_words[i] = state[3-i];
    // rotate state right 8x
    tmp = state[7];
    memmove(state+1,state,7);
    state[0]=tmp;

    // 1f1c
    box_perm_ctrl_words[0] ^= BYTE(BITv(msgkey[1], 5), BITv(msgkey[4], 1), BITv(msgkey[1], 2), BITv(msgkey[5], 6), BITv(msgkey[2], 7), BITv(msgkey[5], 3), BITv(msgkey[2], 4), BITv(msgkey[5], 0));
    box_perm_ctrl_words[1] ^= BYTE(BITv(msgkey[2], 1), BITv(msgkey[6], 5), BITv(msgkey[3], 6), BITv(msgkey[6], 2), BITv(msgkey[0], 7), BITv(msgkey[3], 3), BITv(msgkey[0], 4), BITv(msgkey[3], 0));
    box_perm_ctrl_words[2] ^= BYTE(BITv(msgkey[0], 1), BITv(msgkey[4], 5), BITv(msgkey[1], 6), BITv(msgkey[4], 2), BITv(msgkey[1], 3), BITv(msgkey[5], 7), BITv(msgkey[1], 0), BITv(msgkey[5], 4));
    box_perm_ctrl_words[3] ^= BYTE(BITv(msgkey[2], 5), BITv(msgkey[5], 1), BITv(msgkey[2], 2), BITv(msgkey[6], 6), BITv(msgkey[3], 7), BITv(msgkey[6], 3), BITv(msgkey[3], 4), BITv(msgkey[6], 0)); // 1f2c
    int box_perm_index = 0; // INTMEM[0x28]

    uint8_t nib, nib2;
    for(int i = 0; i < 4; i++) {  // 1f34
      uint8_t box_perm_ctrl = box_perm_ctrl_words[i]; // 1f36
      do {
        nib = cipherblock[box_perm_index >> 1];
        if(!(box_perm_index & 1)) {
          nib >>= 4;
        }
        nib &= 0xf;

        switch(box_perm_ctrl >> 6) {
        case(0): {
          if((nib & 0xc) == 0) {  // 1f52
            nib2 = cipherblock[(box_perm_index ^ 8) >> 1]; // 1f60 .. 1f64
            if(!(box_perm_index & 1)) {
              // swap nibbles
              nib2 >>= 4;                                  // 1f6b
            }
            nib2 &= 0xf;                                   // 1f6c

            nib =   nib + (nib2  & 3);                     // 1f6f
            nib = ((nib + (nib2 >> 2)) & 3) | 0xc;         // 1f78 .. 1f7e
          } else {
            nib -= 4;
          }
          break;
        }
        case(1): {
          if((nib & 0x3) == 0) {                           // 1f94 .. 1f96
            nib2 = cipherblock[(box_perm_index ^ 2) >> 1];
            if(!(box_perm_index & 1)) {
                nib2 >>= 4;                                // 1fb3
            }
            nib2 &= 0xf;                                   // 1fb4

            nib >>= 2;                                     // 1fa2 .. 1fa6
            nib =    nib + (nib2 & 3);                     // 1fb7, 1fbb
            nib = (((nib + (nib2>>2)) & 3) << 2) | 3;      // .. 1fc8
          } else {
            nib-=1;                                        // 1f98 .. 1f9d
          }
          break;
        }
        case(2): {
          if((nib & 0xc) == 0xc) {                         // 1fde .. 1fe0
            nib2 = cipherblock[(box_perm_index ^ 4) >> 1]; // 1fe9 .. 1ff1
            if(!(box_perm_index & 1)) {
              nib2 >>= 4;                                  // 1ff4
            }
            nib2 &= 0xf;                                   // 1ff5

            nib &= 3;                                      // 1fe3 .. 1fe7
            nib =    nib + (nib2 & 3);                     // 1ff8, 1fbb
            nib = (((nib + (nib2>> 2))) & 3);              // 1ffe .. 2005
          } else {
            nib += 4;                                      // 200a .. 200e
          }
          break;
        }
        default: {
          if((nib & 3) == 3) {                             // 2021 .. 2023
            nib2 = cipherblock[(box_perm_index ^ 1) >> 1]; // .. 202e..2036
            if(box_perm_index & 1) {
              nib2 >>= 4;                                  // 2039
            }
            nib2 &= 0xf;                                   // 203a

            nib >>= 2;                                     // 202c
            nib =   nib + (nib2 & 3);                      // 203d, 2041
            nib = ((nib + (nib2>>2)) & 3) << 2;            // 2043 .. 204c
          } else {
            nib++;
          }
          break;
        }
        }
        tmp = cipherblock[box_perm_index >> 1];            // 2058
        if(!(box_perm_index & 1)) {
          tmp &= 0xf;
          nib <<= 4;
        } else {
          tmp &= 0xf0;                                     // 2063 ..
        }
        tmp |= nib;
        cipherblock[box_perm_index >> 1] = tmp;            // 2068 .. 2069
        box_perm_ctrl = (box_perm_ctrl << 2) | (box_perm_ctrl >> 6); // 2072 .. 2076
      } while((++box_perm_index & 3) != 0);
    }

    // step 6. fix byte permutation
    tmp = cipherblock[0];           // 2087 ..
    cipherblock[0] = cipherblock[3];
    cipherblock[3] = cipherblock[4];
    cipherblock[4] = cipherblock[6];
    cipherblock[6] = cipherblock[7];
    cipherblock[7] = cipherblock[2];
    cipherblock[2] = cipherblock[1];
    cipherblock[1] = cipherblock[5];
    cipherblock[5] = tmp;              // .. 2097

    // step 8 nibble switch
    tmp = BYTE(BITv(msgkey[3], 5), BITv(msgkey[6], 1), BITv(msgkey[0], 6), BITv(msgkey[3], 2),
               BITv(msgkey[0], 3), BITv(msgkey[4], 7), BITv(msgkey[0], 0), BITv(msgkey[4], 4));
    for(int i = 0; i < 8; i++, tmp >>= 1) {                // 20c3, 20cc, 20cb
      if(tmp & 1) {
        // swap nibbles
        cipherblock[i] = (cipherblock[i] << 4) | (cipherblock[i] >> 4); // 20c9
      }
    }
    // step 10. SBOXes
    for(int i = 0; i < 8; i++) {
      tmp1 = map_sbox(i,cipherblock[i],0);
      tmp = cipherblock[i];
      cipherblock[i] = tmp1;                               // 20da
      cipherblock[i] |= map_sbox(i,tmp >> 4,1);
    }
  }
}

uint8_t sbt_crypt_byte(sbt_ctx *ctx, uint8_t res) { // 1cf5
  // entry point
  // called from: 1b77 1bea 2368 247a 261b 2731
  //printf("\t%02x ^ %02x(%d) = %02x\n", res, cipherblock[cipherblock_idx], cipherblock_idx, res ^ cipherblock[/*r1*/cipherblock_idx]);
  res ^= ctx->cipherblock[/*r1*/ctx->cipherblock_idx++];
  if(ctx->cipherblock_idx == 8) {
    sbt_core(ctx->state, ctx->ctrlvar, ctx->cipherblock);
    //dump(ctx->cipherblock, sizeof(ctx->cipherblock), "cb: ");
    ctx->cipherblock_idx=0;
  }
  return res;
}

static void sbt_init(sbt_ctx *ctx, const uint8_t *nonce, const uint8_t *key) {
  // only called from sbt_set_key()
  // preliminary fill = key[:8] ^ intmem[0x2d:0x30]
  //for(i=0x2d;i<0x35;i++, ptr++) {
  for(int i=0;i<8;i++) {
    if(i<3) {
      ctx->cipherblock[i] ^= key[i]; // 1c91
    } else {
      ctx->cipherblock[i]= key[i];
    }
  } // 1c98

  // preliminary control (56 bits) = key[8:]
  memcpy(ctx->ctrlvar, key+8, 7); // 1c9f
  TRACE(0x1ca2);

  // preserve preliminary fill
  memcpy(ctx->state, ctx->cipherblock, 8); // 1cab
  TRACE(0x1cae);

  sbt_core(ctx->state, ctx->ctrlvar, ctx->cipherblock);
  TRACE(0x1cb1);

  // hard coded fixed fill at 0x2c5c
  uint8_t fixed_fill[8] = { 0xf5, 0xc0, 0x7a, 0x10, 0x8a, 0xaf, 0x17, 0xcf };

  // output of sbt_full becomes control variable
  memcpy(ctx->ctrlvar, ctx->cipherblock, 7);
  // initial fill becomes fixed_fill
  memcpy(ctx->cipherblock, fixed_fill, 8); // 1cbf, 1cc4
  TRACE(0x1cc2);

  // 0x7f41 also becomes fixed fill
  memcpy(ctx->state, ctx->cipherblock, 8);
  TRACE(0x1cd1)

  //dump(ctx->ctrlvar, sizeof(ctx->ctrlvar), "cv: ");
  sbt_core(ctx->state, ctx->ctrlvar, ctx->cipherblock);
  //dump(ctx->cipherblock, sizeof(ctx->cipherblock), "cb: ");
  TRACE(0x1cd4);

  //memcpy(INTMEM + 0x25, nonce,3);
  ctx->cipherblock_idx=0;
  memcpy(ctx->state + 5, nonce, 3);
  TRACE(0x1cf4)
}

void sbt_set_key(sbt_ctx *ctx, uint8_t *nonce, const uint8_t *key) { // 1c6f
  // entry point
  // called from 1b42, 1bc3, 2362, 25d6
  // input is dptr, flag is passed in the carry flag of the psw
  // push input // 1c6f .. 1c71
  memcpy(ctx->cipherblock, nonce, 3);
  sbt_init(ctx, nonce, key);
}

void sbt_decrypt(uint8_t *ct, const uint8_t *key) {
  sbt_ctx ctx;

  uint8_t tmp, r2, r3;
  uint8_t tbit, CY;
  int dptr = 0;
  do {
    for(int i=6;i>0;i--) {
      tmp = ct[dptr];
      if(tmp == 0xfe) continue;
      dptr++;
      if(i==1 && tmp!=' ') {
        printf("ERROR IN TEXT, PRESS LEFT ARROW!\n");
        printf("dptr: %x, %c (%02x)\n", dptr, 0x40 | tmp, tmp);
        return;
      }
    }
  } while(ct[dptr]!=0xfe);

  sbt_set_key(&ctx, ct, key);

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
      //printf("%d, ", tmp & 0x3f);
      tmp = sbt_crypt_byte(&ctx, tmp);

      tmp &= 0x3f; // 1b7a
      printf("%c", (tmp<32)?(0x40|tmp):tmp);
    }
  } while (ct[dptr++]!=0xfe && ct[dptr]!=' ' && ct[dptr]!=0xfe);
  printf("\n");
}

void sbt_encrypt(const uint8_t *plaintext, const uint8_t *key, const uint8_t prevcb0[5], uint8_t *output) {
  sbt_ctx ctx;
  // skip_print = print_output_query();
  uint8_t tmp;
  int optr=0;

  // get 5 values [1..16] by xoring what is in ram
  // with the value of the 8bit reloading TL0 timer
  // this is like a "nonce/iv" but quite predictable
  // since this loop is static, if there are no interrupts
  // then TL0 increases by 11 in each iteration.
  // unless there are interrupts...
  // see also emu-timer-1ba8.py

  // the following are "nonces" from original hw
  // BAMLK HCAMM EGLLA LEEIC JDMNJ
  // only the bottom nibble is "random" the top nibble is all zero

  uint8_t nonce[5]={0};
  uint16_t dptr = 0;
  uint8_t TL0 = 0;
  if(prevcb0 != NULL) {
    memcpy(nonce, prevcb0, 5);
  }
  for(int i = 0; i < 5; i++, dptr++, TL0+=15) {
    tmp = TL0;
    tmp = (nonce[dptr] ^ tmp) & 0xf;
    tmp = tmp + 1;
    nonce[dptr] = tmp;
    //printf("%c", 0x40|tmp); //putc_maybe_print(tmp,skip_print);
    output[optr++]=0x40|tmp;
  }
  //printf(" "); //putc_maybe_print(' ',skip_print);
  output[optr++]=' ';
  sbt_set_key(&ctx, nonce,key);
  //dump(ctx.cipherblock, 8, "cb0");

  //copy result of sbt_set_key to 0x72d2
  memcpy(nonce, ctx.cipherblock, 5); //1bc6..1bcf

  uint8_t tbit, CY;
  dptr = 0;
  // see sketchy.py for how the bits of *dptr and *intmem[4a..4c] are processed before ouptut
  uint8_t buf[3]={0};
  while(plaintext[dptr]!=0xfe) {
    for(uint8_t r0 = 0;r0<3;r0++) {
      tmp = plaintext[dptr];
      if(tmp == 0xfe) {
        tmp = 0x5f;
      } else {
        dptr++;
      }
      tmp = sbt_crypt_byte(&ctx,tmp);
      buf[r0] = tmp;
    }
    // scramble output for transmission
    // expands every 3 "bytes" - really only the lower 6 bits / byte
    // into 5 char groups also using only 6 bits
    uint8_t r0 = 0;
    CY = 0; // the cjne at 1bef clears CY due to r0==0x4d
    for(uint8_t r2 = 5; r2>0; r2--) {
      tmp = 0; // 1bf8
      for(uint8_t r3 = 4;r3>0;r3--) {
        // 1bf9 xchg a, intmem[r0]
        uint8_t tmp1 = tmp;
        tmp=buf[r0];
        buf[r0]=tmp1;

        // 1bfa rrc a
        tbit = CY;
        CY = tmp & 1;
        tmp = tbit | (tmp >> 1);

        // 1bfb xchg a, intmem[r0]
        tmp1 = tmp;
        tmp=buf[r0];
        buf[r0]=tmp1;

        // 1bfc rlc a
        tbit=CY;
        CY=tmp & 0x80;
        tmp=(tmp<<1) | tbit;

        if(++r0 == 3) r0 = 0;
      }
      tmp++;
      //printf("%c", 0x40|tmp); // really putc_maybe_print()
      output[optr++]=0x40|tmp;
      //output[optr++]=tmp;
    }
    //printf(" "); // really putc_maybe_print(' ')
    output[optr++]=' ';
  }
  output[optr++]=0xfe;
}
