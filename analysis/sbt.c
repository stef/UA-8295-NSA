// run with gcc -Wall -g -o sbt sbt.c && ./sbt
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

// Addresses
// 0x25 [8] copy of LFSR/cryptovariable
//     0x25 is set to 0x9c at the beginning of the mainloop.
// 0x2d [8] LFSR/crypto variable
// 0x35 [7] effective crypto variable
// 0x3f [1] index into cipherblock for next byte to xor with, 0x2c..0x34
// 0x7f41 [8] = cryptovariable/state
// 0x72d7 [15] crypto key - keyed in via keyboard

static uint8_t ctrlvar[7]={0};      // INTMEM[0x35..0x3c]
static uint8_t cipherblock_idx={0}; // INTMEM[0x3f]
static uint8_t cipherblock[8]={0};  // INTMEM[0x2d..0x34]
static uint8_t state[8]={0}; // EXTMEM[0x7f41..0x7f49]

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

static uint8_t assign_bit(const uint8_t dst, const int bit, const int pos) {
  return (dst & ~(1U << pos)) | (bit << pos);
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

static inline uint8_t map_sbox(const int i, const uint8_t in, const uint8_t hi_nibble) {
  return SBOX[(i*16) + (in & 0xf)] & (0xf << (4 * hi_nibble));
}

static inline uint8_t rrc(const uint8_t val, const uint8_t cf_in, uint8_t *cf_out) {
  *cf_out = val & 1;
  return (cf_in << 7) | (val >> 1);
}

static void sbt(void) { // fn_1d20
  // main function doing the dance called only from sbt_full() and sbt_short()
  // short: sbt(0x7f44, 0x30);
  // full:  sbt(0x7f41, 0x2d);

  uint8_t cf = 0;
  uint8_t tmp, r1, tmp1;

  // initialize LFSR
  memcpy(cipherblock, state, 8); // 1d27
  TRACE(0x1d27);

  // step 1 - initial fill  - LFSR (1 + x^32 + x^63) 64 steps
  for(int i = 0; i<8; i++) {
    tmp = (cipherblock[0] ^ cipherblock[4]) >> 1 | (cipherblock[1] ^ cipherblock[5]) << 7;
    for(int j = 7; j >= 0; j--) {
      tmp1 = cipherblock[j];
      cipherblock[j] = tmp;
      tmp = tmp1;
    }
  } // 1d3c
  TRACE(0x1d3c);

  // copy back LFSRed key to extmem src.
  memcpy(state, cipherblock, 8); // 1d48
  TRACE(0x1d48);

  // copy work-array to bitmapped area, as a copy from which to
  // calculate the fixed permutation of the next step.
  uint8_t fillcopy[8]={0};
  memcpy(fillcopy, cipherblock, 8); // 1d60
  TRACE(0x1d60);

  // step 2 - fixed bit permutation
  cipherblock[0] = BYTE(BITv(fillcopy[4],4),BITv(fillcopy[1],5),BITv(fillcopy[3],1),BITv(fillcopy[7],6),BITv(fillcopy[0],5),BITv(fillcopy[6],0),BITv(fillcopy[5],7),BITv(fillcopy[2],3));
  cipherblock[1] = BYTE(BITv(fillcopy[3],2),BITv(fillcopy[0],7),BITv(fillcopy[7],1),BITv(fillcopy[1],0),BITv(fillcopy[6],3),BITv(fillcopy[4],5),BITv(fillcopy[5],4),BITv(fillcopy[2],0));
  cipherblock[2] = BYTE(BITv(fillcopy[7],5),BITv(fillcopy[3],3),BITv(fillcopy[1],3),BITv(fillcopy[5],1),BITv(fillcopy[0],3),BITv(fillcopy[2],4),BITv(fillcopy[6],2),BITv(fillcopy[4],1));
  cipherblock[3] = BYTE(BITv(fillcopy[5],5),BITv(fillcopy[3],0),BITv(fillcopy[0],1),BITv(fillcopy[4],3),BITv(fillcopy[1],6),BITv(fillcopy[6],7),BITv(fillcopy[2],2),BITv(fillcopy[7],3));
  cipherblock[4] = BYTE(BITv(fillcopy[2],5),BITv(fillcopy[6],4),BITv(fillcopy[4],7),BITv(fillcopy[0],6),BITv(fillcopy[5],6),BITv(fillcopy[7],7),BITv(fillcopy[3],5),BITv(fillcopy[1],2));
  cipherblock[5] = BYTE(BITv(fillcopy[6],5),BITv(fillcopy[4],2),BITv(fillcopy[3],6),BITv(fillcopy[5],2),BITv(fillcopy[1],7),BITv(fillcopy[2],6),BITv(fillcopy[7],4),BITv(fillcopy[0],2));
  cipherblock[6] = BYTE(BITv(fillcopy[5],0),BITv(fillcopy[7],2),BITv(fillcopy[1],4),BITv(fillcopy[3],4),BITv(fillcopy[4],6),BITv(fillcopy[6],1),BITv(fillcopy[0],0),BITv(fillcopy[2],1));
  cipherblock[7] = BYTE(BITv(fillcopy[6],6),BITv(fillcopy[0],4),BITv(fillcopy[1],1),BITv(fillcopy[7],0),BITv(fillcopy[3],7),BITv(fillcopy[2],7),BITv(fillcopy[4],0),BITv(fillcopy[5],3));
  TRACE(0x1e30);

  // 1e30
  // main loop
  uint8_t thingy, // wth is thingy
    ctrlvar_iter_ctrl = 0x9c; // 1e32
  for(int round = 0; round < 8; round++) {

    // update control variable
    for(int i=(ctrlvar_iter_ctrl & 0x80)?5:2;i!=0; i--) { // 1e35, 1e3b, 1e59
      // ctrlvar_iter_ctrl has this binary value: 10011100 so 4x2
      // and 4x5 iterations
      cf = BITv(ctrlvar[3],4); // 1e44
      TRACE(0x1e46);
      for(int j=0; j<7; j++) {
        ctrlvar[j] = rrc(ctrlvar[j], cf, &cf); // 1e4a
        TRACE(0x1e4e);
      } // 1e4e
      TRACE(0x1e57);
      ctrlvar[3] = assign_bit(ctrlvar[3],cf,3); // 1e57
    }
    // rotate ctrlvar_iter_ctrl left
    ctrlvar_iter_ctrl = ctrlvar_iter_ctrl << 1 | ctrlvar_iter_ctrl >> 7; // 1e5c .. 1e5f
    TRACE(0x1e61);

    // 1e61 .. 1e8e
    uint8_t nibble_swap_ctrl_words[4]={0};
    for(int i=0;i<4;i++) nibble_swap_ctrl_words[i] = state[3-i];
    // rotate state right 8x
    tmp = state[7];
    memmove(state+1,state,7);
    state[0]=tmp;

    TRACE(0x1e8e);
    // 1f1c
    nibble_swap_ctrl_words[0] ^= BYTE(BITv(ctrlvar[1], 5), BITv(ctrlvar[4], 1), BITv(ctrlvar[1], 2), BITv(ctrlvar[5], 6), BITv(ctrlvar[2], 7), BITv(ctrlvar[5], 3), BITv(ctrlvar[2], 4), BITv(ctrlvar[5], 0));
    nibble_swap_ctrl_words[1] ^= BYTE(BITv(ctrlvar[2], 1), BITv(ctrlvar[6], 5), BITv(ctrlvar[3], 6), BITv(ctrlvar[6], 2), BITv(ctrlvar[0], 7), BITv(ctrlvar[3], 3), BITv(ctrlvar[0], 4), BITv(ctrlvar[3], 0));
    nibble_swap_ctrl_words[2] ^= BYTE(BITv(ctrlvar[0], 1), BITv(ctrlvar[4], 5), BITv(ctrlvar[1], 6), BITv(ctrlvar[4], 2), BITv(ctrlvar[1], 3), BITv(ctrlvar[5], 7), BITv(ctrlvar[1], 0), BITv(ctrlvar[5], 4));
    nibble_swap_ctrl_words[3] ^= BYTE(BITv(ctrlvar[2], 5), BITv(ctrlvar[5], 1), BITv(ctrlvar[2], 2), BITv(ctrlvar[6], 6), BITv(ctrlvar[3], 7), BITv(ctrlvar[6], 3), BITv(ctrlvar[3], 4), BITv(ctrlvar[6], 0)); // 1f2c
    TRACE(0x1f2c);
    int nibble_swap_index = 0; // INTMEM[0x28]

    for(int i = 0; i < 4; i++) {  // 1f34
      TRACE(0x1f36); // nibble_swap_ctrl is INTMEM[0x29], nibble_swap_ctrl_words is INTMEM[0x29-0x2c]
      uint8_t nibble_swap_ctrl = nibble_swap_ctrl_words[i]; // 1f36
      do {
        tmp = cipherblock[nibble_swap_index >> 1];
        if(!(nibble_swap_index & 1)) {
          tmp >>= 4;
        }
        tmp &= 0xf;
        thingy = tmp;  // 1f50

        switch(nibble_swap_ctrl >> 6) {
        case(0): {
          if((tmp & 0xc) == 0) {  // 1f52
            tmp = cipherblock[(nibble_swap_index ^ 8) >> 1]; // 1f60 .. 1f64
            TRACE(0x1f64);
            if(!(nibble_swap_index & 1)) {
              // swap nibbles
              TRACE(0x1f6b);
              tmp >>= 4; // 1f6b
            }
            tmp &= 0xf; // 1f6c

            thingy += tmp & 3; // 1f6f
            thingy = ((((tmp << 6) | (tmp >> 2)) + thingy) & 3) | 0xc; // 1f78 .. 1f7e
            TRACE(0x1f80);
          } else {
            TRACE(0x1f52);
            thingy -= 4;
          }
          break;
        }
        case(1): {
          if((tmp & 0x3) == 0) {  // 1f94 .. 1f96
            tmp = cipherblock[(nibble_swap_index ^ 2) >> 1];
            TRACE(0x1fb1);
            if(!(nibble_swap_index & 1)) {
                TRACE(0x1fb3);
                tmp >>= 4; // 1fb3
            }
            TRACE(0x1fb4);
            tmp &= 0xf; // 1fb4

            thingy = (thingy << 6) | (thingy >> 2); // 1fa2 .. 1fa6
            thingy += tmp & 3; // 1fb7, 1fbb
            tmp = ((((tmp << 6) | (tmp >> 2)) + thingy) & 3);
            thingy = ((tmp >> 6) | (tmp << 2)) | 3;  // 1fbd .. 1fc8
            TRACE(0x1fca);
          } else {
            thingy-=1; // 1f98 .. 1f9d
            TRACE(0x1f9f);
          }
          break;
        }
        case(2): {
          if((tmp & 0xc) == 0xc) { // 1fde .. 1fe0
            TRACE(0x1fe3);
            tmp = cipherblock[(nibble_swap_index ^ 4) >> 1]; // 1fe9 .. 1ff1
            TRACE(0x1ff1);
            if(!(nibble_swap_index & 1)) {
              TRACE(0x1ff4);
              tmp >>= 4; // 1ff4
            }
            TRACE(0x1ff5);
            tmp &= 0xf; // 1ff5

            thingy &= 3; // 1fe3 .. 1fe7
            thingy += tmp & 3; // 1ff8, 1fbb
            thingy = ((((tmp << 6) | (tmp >> 2)) + thingy) & 3); // 1ffe .. 2005
            TRACE(0x2007);
          } else {
            thingy += 4; // 200a .. 200e
            TRACE(0x2010);
          }
          break;
        }
        default: {
          if((tmp & 3) == 3) { // 2021 .. 2023
            TRACE(0x202e);
            tmp = cipherblock[(nibble_swap_index ^ 1) >> 1];  // .. 202e..2036
            TRACE(0x2036);
            if(nibble_swap_index & 1) {
              TRACE(0x2039);
              tmp >>= 4; // 2039
            }
            tmp &= 0xf; // 203a

            thingy = (thingy >> 2) & 3; // 202c
            thingy += tmp & 3; // 203d, 2041
            tmp = ((((tmp << 6) | (tmp >> 2)) + thingy) & 3); // 2043 .. 2048
            thingy = ((tmp << 2) | (tmp >> 6)) ; // 204a .. 204c
            TRACE(0x204e);
          } else {
            thingy++;
          }
          break;
        }
        }
        TRACE(0x2052);
        r1 = nibble_swap_index >> 1;
        tmp = cipherblock[r1]; // 2058
        TRACE(0x2058);
        if(!(nibble_swap_index & 1)) {
          tmp &= 0xf;
          cipherblock[r1] = tmp; // 205d
          TRACE(0x205d);
          tmp = thingy;
          tmp = (tmp <<4) | (tmp >> 4); // 2060
        } else {
          TRACE(0x2063);
          tmp &= 0xf0;        // 2063 ..
          cipherblock[r1] = tmp;
          TRACE(0x2066);
          tmp = thingy; // 2066
        }

        TRACE(0x2068);
        cipherblock[r1] |= tmp; // 2068 .. 2069
        nibble_swap_ctrl = (nibble_swap_ctrl << 2) | (nibble_swap_ctrl >> 6); // 2072 .. 2076
        TRACE(0x2076);
      } while((++nibble_swap_index & 3) != 0);
    }

    TRACE(0x2087);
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
    tmp = BYTE(BITv(ctrlvar[3], 5), BITv(ctrlvar[6], 1), BITv(ctrlvar[0], 6), BITv(ctrlvar[3], 2),
               BITv(ctrlvar[0], 3), BITv(ctrlvar[4], 7), BITv(ctrlvar[0], 0), BITv(ctrlvar[4], 4));
    //cf = BITv(ctrlvar[6], 1); // this bit makes no sense, it is rotated in
                                // and due to 8 rotations, will be rotated into cf only
                                // after the last iteration of the loop
    TRACE(0x20c1);
    for(int i = 0;  // 20c3
        i < 8;      // 20cc
        i++) {      // 20cb
      tmp = rrc(tmp, cf, &cf); // 20c5
      if(cf) {
        // swap nibbles
        cipherblock[i] = (cipherblock[i] << 4) | (cipherblock[i] >> 4); // 20c9
      }
    }
    TRACE(0x20d2);
    // step 10 SBOXes
    for(int i = 0;        // 20d2
          //ptr = 0x2102; // 20cf
          // ptr = 0;     // 20cf
        i < 8;            // 20ef
        i++) {            // 20e3
      //ptr+=0x10)     {  // 20e4 .. 20ed
      TRACE(0x20d4);
      //tmp1 = SBOX[(i*16) + (cipherblock[i] & 0xf)] & 0xf; // 20d4 .. 20d8
      tmp1 = map_sbox(i,cipherblock[i],0);
      tmp = cipherblock[i];
      cipherblock[i] = tmp1;  // 20da
      TRACE(0x20db);
      tmp = ((tmp & 0xf) <<4) | ((tmp & 0xf0) >> 4); // 20db
      //cipherblock[i] |= (SBOX[(i*16) + (tmp & 0xf)] & 0xf0); // 20de .. 20e2
      cipherblock[i] |= map_sbox(i,tmp,1);
      TRACE(0x20e3);
    }
  }
  TRACE(0x20f9);
}

static uint8_t crypt_byte(uint8_t res) { // 1cf5
  // entry point
  // called from: 1b77 1bea 2368 247a 261b 2731
  //printf("\t%02x ^ %02x(%d) = %02x\n", res, cipherblock[cipherblock_idx], cipherblock_idx, res ^ cipherblock[/*r1*/cipherblock_idx]);
  res ^= cipherblock[/*r1*/cipherblock_idx++];
  if(cipherblock_idx == 8) {
     sbt();
     dump(cipherblock, sizeof(cipherblock), "cb: ");
     cipherblock_idx=0;
  }
  return res;
}

static void sbt_init(const uint8_t *nonce, const uint8_t *key) {
  // only called from set_key() and parametric_entry()
  // preliminary fill = key[:8] ^ intmem[0x2d:0x30]
  //for(i=0x2d;i<0x35;i++, ptr++) {
  for(int i=0;i<8;i++) {
    if(i<3) {
      cipherblock[i] ^= key[i]; // 1c91
    } else {
      cipherblock[i]= key[i];
    }
  } // 1c98

  // preliminary control (56 bits) = key[8:]
  memcpy(ctrlvar, key+8, 7); // 1c9f
  //TRACE(0x1ca2);

  // preserve preliminary fill
  memcpy(state, cipherblock, 8); // 1cab
  //TRACE(0x1cae);

  sbt();
  //TRACE(0x1cb1);

  // hard coded fixed fill at 0x2c5c
  uint8_t fixed_fill[8] = { 0xf5, 0xc0, 0x7a, 0x10, 0x8a, 0xaf, 0x17, 0xcf };

  // output of sbt_full becomes control variable
  memcpy(ctrlvar, cipherblock, 7);
  // initial fill becomes fixed_fill
  memcpy(cipherblock, fixed_fill, 8); // 1cbf, 1cc4
  //TRACE(0x1cc2);

  // 0x7f41 also becomes fixed fill
  memcpy(state, cipherblock, 8);
  //TRACE(0x1cd1)

  dump(ctrlvar, sizeof(ctrlvar), "cv: ");
  sbt();
  dump(cipherblock, sizeof(cipherblock), "cb: ");
  //TRACE(0x1cd4);

  // todo why was this memcpy needed?
  //memcpy(INTMEM + 0x25, nonce,3);
  cipherblock_idx=0;
  memcpy(state + 5, nonce, 3);
  //TRACE(0x1cf4)
}

static void set_key(const uint8_t *key) { // 1c5d
  // entry point
  // called from 1aad if (EXTMEM[0x7308] & 1)
  // 1aad seems to print the "key: {key}"
  // push 0x7f41    // 1c5d .. 1c63
  // 15 char key is stored at PROGMEM + 0x72d7
  memset(cipherblock, 0, 3); // 1c67 .. 1c6b
  sbt_init(state, key);
} // 1c6d

static void parametric_entry(const uint8_t *nonce, const uint8_t *key) { // 1c6f
  // entry point
  // called from 1b42, 1bc3, 2362, 25d6
  // input is dptr, flag is passed in the carry flag of the psw
  // push input // 1c6f .. 1c71
  memcpy(cipherblock, nonce, 3);
  sbt_init(nonce, key);
}

/*
 *  checks if what ever intmem[42:43] points to at is 5 letter codes
 *  seperated by spaces and terminated by \xfe.  if so, uses the first
 *  5 letter block with parametric_entry() and then does something
 *  weird with each remaining letter block with bitwise manipulations
 *  together with intmem[0x4a:0x4c] and calls crypt byte on the result
 *  of the manipulation.
 */
static void decrypt(uint8_t *ct, const uint8_t *key) {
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

  parametric_entry(ct, key);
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
      tmp = crypt_byte(tmp);

      tmp &= 0x3f; // 1b7a
      printf("%c", (tmp<32)?(0x40|tmp):tmp);
    }
  } while (ct[dptr++]!=0xfe && ct[dptr]!=' ' && ct[dptr]!=0xfe);
}

void encrypt(uint8_t *plaintext, const uint8_t *key, uint8_t *output) {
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

  uint8_t nonce[5];
  uint16_t dptr = 0;

  // todo can replace i with dptr, but i starts at 5 goes down, while dptr goes up...
  for(int i = 5; i>0; i--, dptr++) {
    tmp = i*11; //TL0;
    tmp = (nonce[dptr] ^ tmp) & 0xf;
    tmp = tmp + 1;
    nonce[dptr] = tmp;
    //printf("%c", 0x40|tmp); //putc_maybe_print(tmp,skip_print);
    output[optr++]=0x40|tmp;
  }
  //printf(" "); //putc_maybe_print(' ',skip_print);
  output[optr++]=' ';
  parametric_entry(nonce,key);

  //copy result of parametric_entry to 0x72d2
  memcpy(nonce, cipherblock, 5); //1bc6..1bcf

  uint8_t tbit, CY;
  dptr = 0;
  // see sketchy.py for how the bits of *dptr and *intmem[4a..4c] are processed before output
  uint8_t buf[3]={0};
  while(plaintext[dptr]!=0xfe) {
    for(uint8_t r0 = 0;r0<3;r0++) {
      tmp = plaintext[dptr];
      if(tmp == 0xfe) {
        tmp = 0x5f;
      } else {
        dptr++;
      }
      tmp = crypt_byte(tmp);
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
    }
    //printf(" "); // really putc_maybe_print(' ')
    output[optr++]=' ';
  }
}

static void key_id(void) {
  printf("key_id: ");
  for(int i=7;i>0;i-=2) {
    putchar((((cipherblock[i]>>4^cipherblock[i-1]) & 0xf) | 0x40) + 1);
  }
  printf("\n");
}

int main(void) {
  //uint8_t fixed_fill[8] = { 0xf5, 0xc0, 0x7a, 0x10, 0x8a, 0xaf, 0x17, 0xcf };
  //memcpy(cipherblock, fixed_fill, 8); // 1cbf, 1cc4
  //memcpy(state, cipherblock, 8);
  //memcpy(ctrlvar, cipherblock, 7);
  //sbt();
  //dump(state, sizeof state, "state");
  //dump(ctrlvar, sizeof ctrlvar, "ctrlvar");
  //return 0;

  const uint8_t key[15]="\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01";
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
  const uint8_t ct[]="GDMIG BGAMF HIGIK ACDGJ GGJOL\xfe";

  uint8_t ctx[sizeof ct-1]={0};
  int i;
  for(i=0;ct[i]!=0xfe;i++) {
    ctx[i]=(ct[i] & 0x3f);
  }
  ctx[i]=ct[i];
  //dump(ctx, sizeof ctx, "ctx");
  decrypt(ctx, key);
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
