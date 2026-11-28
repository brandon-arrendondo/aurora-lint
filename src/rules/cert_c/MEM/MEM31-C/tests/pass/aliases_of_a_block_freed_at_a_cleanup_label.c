/*
 * Rule: MEM31-C
 * Source: synthetic
 * Status: PASS - The iterator and tail names of a block are released with it at a cleanup label
 *
 * `pos` and `src` walk the buffer `b64` holds, and `last` and `signer`
 * walk the list `certs` holds. Each block is freed under its own name,
 * on the path that falls through and at the label every `goto` reaches,
 * which releases it under every name that holds it. On the fall-through
 * path `certs` is set to NULL after its free, so by the label it holds
 * nothing, yet each `goto` left it holding the list wherever `last` or
 * `signer` did. A callee that frees its argument releases the block
 * under every name as well.
 */
#include <stdlib.h>
#include <stdio.h>

struct cert {
    struct cert *next;
    int k;
};

int check(struct cert *c);
struct cert *issuer_of(void);

static void cert_release(struct cert *c)
{
    free(c);
}

int squeeze(int x)
{
    char *b64 = NULL, *pos, *src;
    int ret = -1;

    if (x)
        goto fail;
    b64 = malloc(16);
    if (!b64)
        goto fail;
    src = pos = b64;
    while (*src) {
        if (*src != '\n')
            *pos++ = *src;
        src++;
    }
    *pos = '\0';
    printf("%s\n", b64);
    ret = 0;
fail:
    free(b64);
    return ret;
}

int find_signer(int n, int extra)
{
    struct cert *certs = NULL, *last = NULL, *cert, *signer, *issuer;
    int i;

    for (i = 0; i < n; i++) {
        cert = malloc(sizeof(*cert));
        if (!cert)
            goto fail;
        if (last == NULL)
            last = certs = cert;
        else {
            last->next = cert;
            last = cert;
        }
    }
    issuer = issuer_of();
    if (extra) {
        signer = issuer;
    } else {
        for (signer = certs; signer; signer = signer->next) {
            if (check(signer))
                break;
        }
        if (!signer)
            goto no_resp;
    }
    free(certs);
    certs = NULL;
    if (check(signer))
        return 3;
    return 0;
no_resp:
    free(certs);
    return 1;
fail:
    free(certs);
    return 2;
}

int find_signer_released(int n)
{
    struct cert *certs = NULL, *signer;

    if (n)
        goto out;
    certs = malloc(sizeof(*certs));
    if (!certs)
        return -1;
    for (signer = certs; signer; signer = signer->next) {
        if (check(signer))
            break;
    }
    if (!signer)
        goto out;
    cert_release(certs);
    certs = NULL;
    return 0;
out:
    cert_release(certs);
    return 1;
}
