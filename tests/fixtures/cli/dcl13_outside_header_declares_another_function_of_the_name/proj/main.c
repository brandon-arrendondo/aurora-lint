#include "cipher.h"
#include <blockcipher.h>
int seal(void *key, unsigned char *out) { unsigned char in[16] = {0}; return block_encrypt(key, in, out); }
int check(void *key) { return block_check(key); }
