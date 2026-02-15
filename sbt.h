#ifndef SBT_H
#define SBT_H

#include <stdint.h>

typedef struct {
  uint8_t state[8];
  uint8_t ctrlvar[7];
  uint8_t cipherblock[8];
  uint8_t cipherblock_idx;
} sbt_ctx;

void sbt_core(uint8_t state[8], uint8_t msgkey[7], uint8_t cipherblock[8]);
void sbt_set_key(sbt_ctx *ctx, uint8_t *nonce, const uint8_t *key);
uint8_t sbt_crypt_byte(sbt_ctx *ctx, uint8_t res);
void sbt_encrypt(const uint8_t *plaintext, const uint8_t *key, const uint8_t prevcb0[5], uint8_t *output);
void sbt_decrypt(uint8_t *ct, const uint8_t *key);

#endif // SBT_H
