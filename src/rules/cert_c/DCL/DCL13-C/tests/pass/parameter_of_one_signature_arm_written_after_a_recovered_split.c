/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - A parameter only the `#else` signature declares is
 * written in the shared body, with that signature's `#ifdef` read from
 * recovered tokens
 *
 * The same split signature as the other `#ifdef`/`#else` case, but a
 * later definition whose own signature is split in two arms makes
 * tree-sitter recover the first `#ifdef` and `#else` as bare tokens
 * before the definition rather than as a conditional around it. The
 * `#ifdef FEATURE_B` local `to` still exists only in the builds without
 * the parameter `to`, which the shared body writes through.
 */

typedef struct node { int state; int fault; struct node *peer; } node_t;
typedef struct link { node_t *owner; } link_t;
typedef int flag_t;
int get_state(int v);
void deliver(node_t *from, node_t *to);
void release(link_t *slot);
void work(void);

#ifdef FEATURE_B
void transfer(node_t *from, link_t *link, flag_t grant)
#else
void transfer(node_t *from, node_t *to, link_t *slot, flag_t grant)
#endif
{
#ifdef FEATURE_B
    if (link->owner == 0) {
        return;
    }
    node_t *to = link->owner;
#else
    release(slot);
#endif
    deliver(from, to);
    to->fault = grant;
}

#ifdef FEATURE_B
static void other(void)
{
    work();
#else
static void other(int v)
{
    (void)v;
#endif
}
