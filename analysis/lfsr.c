#include <stdio.h>
#include <stdint.h>
#include <string.h>

void lfsr(const uint8_t input[8], uint8_t output[8]) {
  uint8_t tmp, tmp1;
  memcpy(output,input,8);
  for(int i = 0; i<8; i++) {
    tmp = (output[0] ^ output[4]) >> 1 | (output[1] ^ output[5]) << 7;
    for(int j = 7; j >= 0; j--) {
      tmp1 = output[j];
      output[j] = tmp;
      tmp = tmp1;
    }
  }
}

int main(void) {
  uint8_t input[8] = "\x0d\x04\x04\x01\x01\x01\x01";
  uint8_t output[8] = {0};
  lfsr(input, output);
  for(int i=0;i<8;i++) printf("%02x", output[i]);
  printf("\n");

  return 0;
}
