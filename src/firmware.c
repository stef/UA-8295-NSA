#include <stdint.h>
#include <string.h>
#include <stdio.h>

typedef uint8_t bool;

// Addresses
// 0x25 [8] copy of LFSR/cryptovariable
//     0x25 is set to 0x9c at the beginning of the mainloop.
// 0x2d [8] LFSR/crypto variable
// 0x35 [7] effective crypto variable
// 0x3f [1] index into cipherblock for next byte to xor with, 0x2c..0x34
// 0x7f41 [8] = cryptovariable/state
// 0x72d7 [15] crypto key - keyed in via keyboard

static uint8_t ctrlvar[7];      // INTMEM[0x35..0x3c]
static uint8_t cipherblock_idx; // INTMEM[0x3f]
static uint8_t cipherblock[8];  // INTMEM[0x2d..0x34]
static uint8_t state[8]; // EXTMEM[0x7f41..0x7f49]

uint8_t INTMEM[256] = {0};
uint8_t EXTMEM[65536] = {0};
uint8_t PROGMEM[32768] = {0};

static const uint8_t fixed_key[15]="2V58RGKLXN49TKD"; // 0x2c4d

#define TRACE(pc) printf("PC: %04x ", pc); \
  printf("                                                        ");\
  for(int iter=0;iter<8;iter++) {          \
    if(iter>0 && iter%4==0)                \
      printf(" ");                         \
    printf("%02x", INTMEM[0x25+iter]); }   \
  printf(" ");                             \
  for(int iter=0;iter<8;iter++) {          \
    if(iter>0 && iter%4==0)                \
      printf(" ");                         \
    printf("%02x", cipherblock[iter]); }   \
  printf(" ");                             \
  for(int iter=0;iter<7;iter++) {          \
    if(iter>0 && iter%4==0)                \
      printf(" ");                         \
    printf("%02x", ctrlvar[iter]); }       \
  printf("\n");

const uint8_t SBOX[128] = {0xF4, 0xAF, 0x8A, 0xD1, 0x3B, 0x02, 0xE8, 0x20,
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

static uint8_t rrc(const uint8_t val, const uint8_t cf_in, uint8_t *cf_out) {
  *cf_out = val & 1;
  return (cf_in << 7) | (val >> 1);
}



/*?*/ void sbt(uint8_t cb_start) { // fn_1d20
  // main function doing the dance called only from sbt_full() and sbt_short()
  // short: sbt(0x7f44, 0x30);
  // full:  sbt(0x7f41, 0x2d);

  uint8_t cf = 0; // carry flag
  uint8_t tmp, r1, tmp1;

  // initialize LFSR
  // workbuf, state
  memcpy(cipherblock + cb_start, state + cb_start, 8-cb_start); // 1d27
  TRACE(0x1d27);

  // step 1 - initial fill  - LFSR (1 + x^32 + x^63) 64 steps
  // workbuf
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
  // workbuf, state
  memcpy(state, cipherblock, 8); // 1d48
  TRACE(0x1d48);

  // copy work-array to bitmapped area, as a copy from which to
  // calculate the fixed permutation of the next step.
  uint8_t fillcopy[8];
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
      for(int i=0; i<7; i++) {
        ctrlvar[i] = rrc(ctrlvar[i], cf, &cf); // 1e4a
        TRACE(0x1e4e);
      } // 1e4e
      TRACE(0x1e57);
      ctrlvar[3] = assign_bit(ctrlvar[3],cf,3); // 1e57
    }
    // rotate ctrlvar_iter_ctrl left
    ctrlvar_iter_ctrl = ctrlvar_iter_ctrl << 1 | ctrlvar_iter_ctrl >> 7; // 1e5c .. 1e5f
    TRACE(0x1e61);

    // 1e61 .. 1e8e
    uint8_t nibble_swap_ctrl_words[4];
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
    int nibble_swap_index = 0;

    for(int i = 0; i < 4; i++) {  // 1f34
      TRACE(0x1f36);
      uint8_t nibble_swap_ctrl = nibble_swap_ctrl_words[i]; // 1f36
      while(1) { // really true? nah there's a break at the end,
                 // but it's not trivial to convert to for(;;)
                 // basically this loops 4 times, based on INTMEM[0x28] % 4 == 0

        tmp = cipherblock[nibble_swap_index >> 1];
        if(!(nibble_swap_index & 1)) {
          tmp >>= 4;
        }
        tmp &= 0xf;
        thingy = tmp;

        if(nibble_swap_ctrl >> 6 == 0) {
          if((tmp & 0xc) == 0) {  // 1f52
            tmp = cipherblock[(nibble_swap_index ^ 8) >> 1]; // 1f60 .. 1f64
            TRACE(0x1f64);
            if(!((nibble_swap_index ^ 8) & 1)) {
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

        } else if(nibble_swap_ctrl >> 6 == 1) {
          if((tmp & 0x3) == 0) {  // 1f94 .. 1f96
            thingy = (thingy << 6) | (thingy >> 2); // 1fa2 .. 1fa6

            tmp = cipherblock[(nibble_swap_index ^ 2) >> 1];
            TRACE(0x1fb1);
            if(!((nibble_swap_index ^ 2) & 1)) {
                TRACE(0x1fb3);
                tmp >>= 4; // 1fb3
            }
            TRACE(0x1fb4);
            tmp &= 0xf; // 1fb4

            thingy += tmp & 3; // 1fb7, 1fbb

            tmp = ((((tmp << 6) | (tmp >> 2)) + thingy) & 3);
            thingy = ((tmp >> 6) | (tmp << 2)) | 3;  // 1fbd .. 1fc8

            TRACE(0x1fca);
          } else {
            thingy-=1; // 1f98 .. 1f9d
            TRACE(0x1f9f);
          }

        } else if(nibble_swap_ctrl >> 6 == 2) {
          if((tmp & 0xc) == 0xc) { // 1fde .. 1fe0
            TRACE(0x1fe3);
            thingy &= 3; // 1fe3 .. 1fe7

            tmp = cipherblock[(nibble_swap_index ^ 4) >> 1]; // 1fe9 .. 1ff1
            TRACE(0x1ff1);
            if(!((nibble_swap_index ^ 4) & 1)) {
              TRACE(0x1ff4);
              tmp >>= 4; // 1ff4
            }
            TRACE(0x1ff5);
            tmp &= 0xf; // 1ff5

            thingy += tmp & 3; // 1ff8, 1fbb

            thingy = ((((tmp << 6) | (tmp >> 2)) + thingy) & 3); // 1ffe .. 2005
            TRACE(0x2007);
          } else {
            thingy += 4; // 200a .. 200e
            TRACE(0x2010);
          }

        } else {
          if((tmp & 3) == 3) { // 2021 .. 2023
            thingy = (thingy >> 2) & 3; // 202c

            TRACE(0x202e);
            tmp = cipherblock[(nibble_swap_index ^ 1) >> 1];  // .. 202e..2036
            TRACE(0x2036);
            if(!((nibble_swap_index ^ 1) & 1)) {
              TRACE(0x2039);
              tmp >>= 4; // 2039
            }
            tmp &= 0xf; // 203a

            thingy += tmp & 3; // 203d, 2041

            tmp = ((((tmp << 6) | (tmp >> 2)) + thingy) & 3); // 2043 .. 2048

            thingy = ((tmp << 2) | (tmp >> 6)) ; // 204a .. 204c
            TRACE(0x204e);
          } else {
            thingy++;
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
        nibble_swap_index++;
        if((nibble_swap_index & 3) == 0)  {
          break;
        }
        nibble_swap_ctrl = (nibble_swap_ctrl << 2) | (nibble_swap_ctrl >> 6); // 2072 .. 2076
        TRACE(0x2076);
      }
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

    TRACE(0x20c1);
    cf = BITv(ctrlvar[6], 1);
    for(int i = 0;  // 20c3
        i < 8;      // 20cc
        i++) {      // 20cb
      tmp = rrc(tmp, cf, &cf); // 20c5
      tmp1 = cipherblock[i];
      cipherblock[i] = tmp;
      tmp = tmp1;
      if(cf) {
        // swap nibbles
        tmp = ((tmp & 0xf) <<4) | ((tmp & 0xf0) >> 4); // 20c9
      }
      tmp1 = cipherblock[i]; //
      cipherblock[i] = tmp;  // 20ca
      tmp = tmp1;          //
      TRACE(0x20cb);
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
      tmp1 = SBOX[(i*16) + (cipherblock[i] & 0xf)] & 0xf; // 20d4 .. 20d8
      tmp = cipherblock[i];
      cipherblock[i] = tmp1;  // 20da
      TRACE(0x20db);
      tmp = ((tmp & 0xf) <<4) | ((tmp & 0xf0) >> 4); // 20db
      tmp &= 0xf;
      cipherblock[i] |= (SBOX[tmp + (i*16)] & 0xf0); // 20de .. 20e2
      TRACE(0x20e3);
    }
  }
  TRACE(0x20f9);
}

void sbt_short(void) { // 1d13
  // (deep) entry point
  // called from 25b4
  //sbt(0x7f44, 3);
  sbt(3);
}

void sbt_full(void) {  // 1d04
  // called from prepare() 2x and from crypt_byte()
  //sbt(0x7f41, 0);
  sbt(0);
}


uint8_t crypt_byte(uint8_t res) { // 1cf5
  // entry point
  // called from: 1b77 1bea 2368 247a 261b 2731
  res ^= cipherblock[/*r1*/cipherblock_idx++];
  cipherblock_idx++;
  if(cipherblock_idx == 7) {
     sbt_full();
     cipherblock_idx=0;
  }
  return res;
}

void sbt_init(uint8_t *output, const uint8_t *key) {
  // only called from default_entry() and parametric_entry()
  if(key == NULL) {
    key = fixed_key;
  }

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
  TRACE(0x1ca2);

  // preserve preliminary fill
  memcpy(state, cipherblock, 8); // 1cab
  TRACE(0x1cae);

  sbt_full();
  TRACE(0x1cb1);

  // hard coded fixed fill at 0x2c5c
  uint8_t fixed_fill[8] = { 0xf5, 0xc0, 0x7a, 0x10, 0x8a, 0xaf, 0x17, 0xcf };

  // output of sbt_full becomes control variable
  memcpy(ctrlvar, cipherblock, 7);
  // initial fill becomes fixed_fill
  memcpy(cipherblock, fixed_fill, 8); // 1cbf, 1cc4
  TRACE(0x1cc2);

  // 0x7f41 also becomes fixed fill
  memcpy(state, cipherblock, 8);
  TRACE(0x1cd1)

  sbt_full();
  TRACE(0x1cd4);

  memcpy(INTMEM + 0x25, output,3);
  cipherblock_idx=0;
  memcpy(state + 5, output, 3);
  TRACE(0x1cf4)
}

void default_entry(void) { // 1c5d
  // entry point
  // called from 1aad if (EXTMEM[0x7308] & 1)
  // 1aad seems to print the "key: {key}"
  // push 0x7f41    // 1c5d .. 1c63
  memset(INTMEM+0x2d, 0, 3); // 1c67 .. 1c6b
  sbt_init(state, PROGMEM + 0x72d7);
} // 1c6d

/*?*/ void parametric_entry(uint8_t *output, const uint8_t *key) { // 1c6f
  // entry point
  // called from 1b42, 1bc3, 2362, 25d6
  // input is dptr, flag is passed in the carry flag of the psw
  // push input // 1c6f .. 1c71
  memcpy(cipherblock, output, 3);
  sbt_init(output, key);
}

/*
 *  checks if what ever intmem[42:43] points to at is 5 letter codes
 *  seperated by spaces and terminated by \xfe.  if so, uses the first
 *  5 letter block with parametric_entry() and then does something
 *  weird with each remaining letter block with bitwise manipulations
 *  together with intmem[0x4a:0x4c] and calls crypt byte on the result
 *  of the manipulation.
 */
void decrypt() {
  uint8_t r6, tmp, r2, r3; //, r5=1;
  uint8_t tbit, CY;
  // r5 = print_output_query();
  uint16_t dptr = INTMEM[42] << 8 | INTMEM[43];
  do {
    for(int i=6;i>0;i--) {
      tmp = EXTMEM[dptr];
      if(tmp == 0xfe) break;
      dptr++;
      if((i!=1 && tmp & 0x80) || tmp!=' ') {
        INTMEM[44] = dptr >> 8;
        INTMEM[45] = dptr & 0xff;
        printf("ERROR IN TEXT, PRESS LEFT ARROW!");
        return;
      }
    }
  } while(EXTMEM[dptr]!=0xfe);

  parametric_entry(&EXTMEM[INTMEM[42]<<8|INTMEM[43]],0);
  r6=0;
  dptr = (INTMEM[42] << 8 | INTMEM[43]) + 6;
  // see sketchy.py for how the bits of *dptr and *intmem[4a..4c] are processed before output
  do {
      uint8_t r0 = 0x4a;
      for(r2 = 5; r2>0; r2--) {
        tmp = EXTMEM[dptr];        // 1b58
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
          tmp=INTMEM[r0];
          INTMEM[r0]=tmp1;
          // 1b63 rrc a
          tbit = CY;
          CY = tmp & 1;
          tmp = tbit | (tmp >> 1);
          // 1b64 xchg a, intmem[r0]
          tmp1 = tmp;
          tmp=INTMEM[r0];
          INTMEM[r0]=tmp1;
          r0++;
          CY=r0<0x4d;
          if(r0==0x4d) r0=0x4a;
        }
      }
      for(r0 = 0x4a;r0!=0x4d;r0++) {
        tmp = INTMEM[r0]; // 1b71
        CY=r0<0x4c;
        if(r0==0x4c) {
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
        printf("%c", tmp); // really putc_maybe_print()
      }
      r6++;
      //if(((r6 & 3)==0) && (r5!=0)) get_keypress(); // r5 == skip_print

      // 1b91..
    } while (EXTMEM[dptr++]!=0xfe && EXTMEM[dptr]!=' ' && EXTMEM[dptr]!=0xfe);
    //if(r5!=0) {
    //  print_crlf();
    //}
}

void encrypt(uint8_t *xram, uint8_t *ram) {
  // skip_print = print_output_query();
  uint16_t dptr = 0x72d2; //&DAT_EXTMEM_72d2;
  uint8_t tmp, in_PSW=0;

  // get 5 values [1..16] by xoring what is in ram
  // with the value of the 8bit reloading TL0 timer
  // this is like a "nonce/iv" but quite predictable
  // since this loop is static, if there are no interrupts
  // then TL0 increases by 11 in each iteration.
  // unless there are interrupts...
  // see also emu-timer-1ba8.py

  // the following are "nonces" from original hw
  // BAMLK HCAMM EGLLA LEEIC JDMNJ

  for(int i = 5; i>0; i--, dptr++) {
    tmp = 19; //TL0;
    tmp = (xram[dptr] ^ tmp) & 0xf;
    in_PSW = (in_PSW & 0xdd) | (tmp == 0) << 1;
    tmp = tmp + 1;
    *xram = tmp;
    //putc_maybe_print(tmp,skip_print);
  }
  //putc_maybe_print(' ',skip_print);
  //parametric_entry(0x72d2,0);

  //copy result of parametric_entry to 0x72d2
  memcpy(xram+0x72d2, ram+0x2d, 5); //1bc6..1bcf

  uint8_t tbit, CY;
  uint8_t r6=0;
  dptr = ram[0x42] << 8 | ram[0x43];
  // see sketchy.py for how the bits of *dptr and *intmem[4a..4c] are processed before ouptu
  while(xram[dptr]!=0xfe) {
    for(uint8_t r0 = 0x4a;r0<0x4d;r0++) {
      tmp = xram[dptr++];
      if(tmp == 0xfe) {
        tmp = 0x5f;
      } else {
        tmp++;
      }
      tmp = crypt_byte(tmp);
      ram[r0] = tmp;
    }
    uint8_t r0 = 0x4a;
    CY = 0; // the cjne at 1bef clears CY due to r0==0x4d
    for(uint8_t r2 = 5; r2>0; r2--) {
      tmp = 0; // 1bf8
      for(uint8_t r3 = 4;r3>0;r3--) {
        // 1bf9 xchg a, intmem[r0]
        uint8_t tmp1 = tmp;
        tmp=ram[r0];
        ram[r0]=tmp1;

        // 1bfa rrc a
        tbit = CY;
        CY = tmp & 1;
        tmp = tbit | (tmp >> 1);

        // 1bfb xchg a, intmem[r0]
        tmp1 = tmp;
        tmp=ram[r0];
        ram[r0]=tmp1;

        // 1bfc rlc a
        tbit=CY;
        CY=tmp & 0x80;
        tmp=(tmp<<1) | tbit;

        if(++r0 == 0x4d) r0 = 0x4a;
      }
      tmp++;
      //putc(tmp); // really putc_maybe_print()
    }
    //putc(' '); // really putc_maybe_print(' ')
    tmp = ++r6; // 1c10 .. 1c11
    //if (((tmp & 1) != 1) && (r5  != '\0')) get_keypress(); // r5 = skip_print
  }
  // if(r5==0) print_crlf(); // r5 := skip_print
}

uint8_t compact_str(uint8_t param, uint8_t *ptr, uint8_t op) { // 279f - 27d4
  // compact 6 bit symbol param at address ptr
  INTMEM[0x21] &= ~(1<<3); // clr 21.3
  switch(op) {
  case 0: { // just store the lower 6 bits at the lower 6 bits of the destination.
    INTMEM[*ptr] = param & 0x3f;
    if(*ptr == 0x49) {
      INTMEM[0x21] |= (1 << 3); // set 21.3
    }
    return 1;
  }
  case 1: { // store the lowest 2 bits at the top 2 bits of the destination
            // store the bits 3-6 at the low nibble at dest+1
    uint8_t tmp = (param >> 2 | param << 6);
    INTMEM[*ptr++] |= (tmp & 0xc0);
    INTMEM[*ptr] = (INTMEM[*ptr] & 0xf0) | (tmp & 0xf);
    return 2;
  }
  case 2: { // store the low nibble at the hi nibble of dest
            // and the high nibble at the low nibble of dest
    INTMEM[*ptr] = (INTMEM[*ptr] & 0xf) | (param << 4);
    INTMEM[++*ptr] = param >> 4;
    return 3;
  }
  default: { // store the low 6 bits at the high 6 bits of dest
    INTMEM[*ptr++] |= ((param >> 2) | (param << 6)) & 0xfc;
    return 0;
  }
  }
}

uint16_t fn_2807(uint16_t ptr) {
  INTMEM[0x49] &= 0x3f;
  //EXTMEM[ptr] = INTMEM[0x40];
  //for(int r0 = 0x41; r0 != 0x4a; r0++) {
  //  EXTMEM[++ptr] = INTMEM[r0];
  //}
  memcpy(EXTMEM + ptr, INTMEM + 40, 10);
  uint8_t last;
  for(int r3 = 78; r3 != 0; r3--) {
    // shift 80 bits INTMEM[0x49:0x40:-1] to the right by 1,
    // shifting the last bit into the carry
    bool cf=0;
    for(int r0 = 0x49, r4 = 0xa; r4 != 0; r4--, r0--) {
      last = rrc(INTMEM[r0], cf, &cf);
      INTMEM[r0] = last;
    }
    if(cf) {
      INTMEM[0x40] ^= 0x26;
      INTMEM[0x41] ^= 0x3;
      INTMEM[0x42] ^= 0x10;
      INTMEM[0x43] ^= 0x37;
      INTMEM[0x44] ^= 0x1a;
      INTMEM[0x45] ^= 0x64;
      INTMEM[0x46] ^= 0x1;
    }
  }
  // INTMEM[0x40..0x48] = [last] + INTMEM[0x40:0x47]
  for(int r0 = 0x40, tmp = last; ++r0 != 0x48;) {
    // swap tmp and intmem[r0]
    int tmp1 = INTMEM[r0];
    INTMEM[r0] = tmp;
    tmp = tmp1;
  }

  // the CJNZ at 0x2840 (previous loop) clears CY when falling through
  bool cf = 0;
  for(int r3 = 2;r3 != 0; r3--) {
    // rotate INTMEM[0x47:0x40:-1] right
    for(int r0 = 0x47, r4 = 8; r4 != 0; r4--, r0--) {
      INTMEM[r0] = rrc(INTMEM[r0],cf,&cf);
    }
  }
  INTMEM[0x40] &= 0xc0;
  EXTMEM[ptr++] |= INTMEM[0x40];
  for(int r0 = 0x41; r0 != 0x47; r0++, ptr++) {
    EXTMEM[ptr] = INTMEM[r0];
  }
  return ptr;
} // 2862

bool fn_2beb(uint8_t param) {
  uint16_t ptr = (*((uint16_t*)(INTMEM + 0x52)) + 1) & 0xfbff ;
  if(INTMEM[0x54] != (ptr>>8) || INTMEM[0x55] != (ptr&0xff)) {
    EXTMEM[ptr]=param;
    // disable interrupts
    *((uint16_t*) INTMEM + 0x52) = ptr;
    // enable interrupts
    return 0;
  }
  return 1;
} // 2c1e

void fn_259c(const uint8_t *key) {
  // does it all, first calls sbt_short, then parametric_entry, then crypt_byte
  INTMEM[0x21] &= 0xef; // clear bit 4

  EXTMEM[0x840a] = 2; // 259e .. 25a3

  INTMEM[0x2d] = EXTMEM[0x8410];
  INTMEM[0x2e] = EXTMEM[0x8411];
  INTMEM[0x2f] = EXTMEM[0x7104];
  sbt_short();  // 25b4
  INTMEM[0x2f] &= 0xfe; // 25b7

  uint8_t r0 = 0x40, r1 = 0x2d;
  uint16_t ptr = 0x7104;
  for(;r1 != 0x30; r0++, r1++, ptr++) {
    EXTMEM[ptr] = INTMEM[r1];
    INTMEM[r0] = INTMEM[r1];
  }

  INTMEM[0x42] |= EXTMEM[0x7308] & 1;

  // originally EXTMEM[0x7308] & 1 was used as a param to
  // parametric_entry to toggle the hardcoded fixed key
  parametric_entry(EXTMEM + 0x7104, key); // 25d6
  // fn_0d58 inlined
  // calls fn_d84(*((uint16_t*) (EXTMEM+0x7163)))
  uint8_t r2, r3, r6, tmp;
  uint8_t r4 = EXTMEM[0x7163];
  uint8_t r5 = EXTMEM[0x7164];
  // fn_d84 inlined
  // uint16_t fn_0d84(uint16_t r4r5)
  do {
    r6 = EXTMEM[0x8412];
    r3 = ~r6 + 1;
    r2 = ~EXTMEM[0x8413] + (r3==0);
  } while(EXTMEM[0x8412] != r6); // if 0x8412 changed since the start of the loop repeat the calc.
  r3 = r3 - r5;
  tmp = r2 - r4; // d9e
  if(r2 < r4) tmp+=0x90;
  if(0x8f < tmp) tmp+=0x70;
  uint16_t fn_0d58res = (tmp << 8) | r3;
  // eofn fn_d84 - might be buggy, but is close enough.
  *((uint16_t*) (INTMEM + 0x44)) = fn_0d58res; // 25dc .. 25df
  INTMEM[0x43] = INTMEM[0x18]; // INTMEM[0x18] == BANK3_R0
  if(INTMEM[0x43] == 0) {
    tmp = (INTMEM[0x19] & 3);
    if(tmp & 2) {
      ptr = 0x72cf;
    } else {
      ptr = 0x72f7;
    }
  } else {
    ptr = 0x7102;
    tmp = 0;
  }
  INTMEM[0x46]=tmp;
  uint8_t code = 1;
  uint8_t iptr = 0x46;
  code = compact_str(EXTMEM[ptr], &iptr, code);
  code = compact_str(EXTMEM[++ptr], &iptr, code);
  ptr = 0x7300;
  code = compact_str(EXTMEM[ptr++], &iptr, code);
  compact_str(EXTMEM[ptr], &iptr, code);

  for(r0=0x44;r0!=0x4a;r0++) {
    crypt_byte(INTMEM[r0]);
  }
  fn_2807(0x7600);
  INTMEM[0x52]=0x78;
  INTMEM[0x53]=0x78;
  INTMEM[0x54]=0;
  INTMEM[0x55]=0;
  for(int i=16, ptr=0x7600;i!=0;i--, ptr++) {
    fn_2beb(EXTMEM[ptr]);
  }
} // 2641

void fn_2362(const uint8_t *key) {
  // todo starts really at 22f0
  // calls parametric_entry and in a loop crypt_byte
  // ...
  EXTMEM[0x7107] = INTMEM[0x40]; // 234d
  EXTMEM[0x7108] = INTMEM[0x41];
  //bool cf = INTMEM[0x42] & 1; // INTMEM[0x42] & 1 determines if key is default or daily.
  EXTMEM[0x7109] = INTMEM[0x41] & 0xfe;

  parametric_entry(EXTMEM + 0x7107, key); // 2362 // instead of key, CY is passed as param, toggling the fixed key

  for(uint8_t r0 = 0x44; // 2365
      r0 != 0x4a;
      r0++) {
    crypt_byte(INTMEM[r0]);
  }

  INTMEM[0x18 /* BANK3_R0 */] = INTMEM[0x43];
  INTMEM[0x40] = INTMEM[0x46]; // 2373
  // fn_27d5(0x46, 1) inlined below
  INTMEM[0x21] &= 0xf7; // clear bit 3
  uint8_t tmp = INTMEM[0x46] & 0xc0;  // 27e8 .. 27e9
  // exchange low nibble of tmp with INTMEM[0x47] // 27ec
  tmp = (tmp & 0xf0) | (INTMEM[0x47] & 0xf);
  INTMEM[0x47] = (INTMEM[0x47] & 0xf0); // no lower nibble from tmp necessary since it has been &ed with 0xc0
  // rotate 2x left
  uint8_t r3 = (tmp >> 2) | (tmp << 6); (void)r3;
  // fn_27d5(0x47, 2) inlined below
  tmp = (INTMEM[0x48] & 3 ) | INTMEM[0x47]; // 27f3 .. 27fa
  // swap nibbles of tmp
  uint8_t r4 = (tmp >> 4) | (tmp << 4); (void)r4;
  // ....
  // todo ends at 2563
}

int main(void) {
  //const uint8_t foo[16]="\xff\xee\xdd\xcc\xbb\xaa\x99\x88\x77\x66\x55\x44\x33\x22\x11\xa5";
  //memcpy(EXTMEM + 0x7f41, foo, sizeof foo);

  //sbt();
  const uint8_t key[15]="\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01";
  memcpy(PROGMEM + 0x72d7,key, sizeof key);

  default_entry();

  printf("result of sbt: ");
  for(int i=0;i<8;i++) {
    printf("%02x ", cipherblock[i]);
  }
  printf("\n");
  for(int i=7;i>0;i-=2) {
    putchar((((cipherblock[i]>>4^cipherblock[i-1]) & 0xf) | 0x40) + 1);
  }
  printf("\n");

  return 0;
}
