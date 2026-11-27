/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - An outer loop bounded by the element count of the array it indexes
 *
 * `ARRAY_SIZE(slots)` is the element-count idiom over `slots`, so the outer
 * loop keeps `i` below its two entries while the inner loop walks a list.
 */
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

struct node { struct node *next; int id; };

int pick(struct node *head)
{
    struct node *slots[2];
    unsigned int i;
    for (i = 0; i < ARRAY_SIZE(slots); i++) {
        for (slots[i] = head; slots[i]; slots[i] = slots[i]->next) {
            if (slots[i]->id == 0)
                break;
        }
    }
    return 0;
}
