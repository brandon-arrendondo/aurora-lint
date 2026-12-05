/* A library header: its own function of the same name, renamed. */
struct block_ctx { unsigned rounds; };
#define block_encrypt lib_block_encrypt
void block_encrypt(const struct block_ctx *ctx, unsigned char *dst,
                   const unsigned char *src);
