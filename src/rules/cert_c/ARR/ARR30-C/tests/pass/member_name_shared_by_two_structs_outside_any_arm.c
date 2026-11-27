/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - Two structs declare a member array of one name with different sizes, outside any arm
 *
 * `state` is eight entries in `struct mouse` and four rows of 32 in `struct pad`.
 * They are two members, not one member declared per preprocessor arm, so
 * the smaller does not size an access to the larger.
 */
#define MAX_BUTTONS 8
#define MAX_PADS 4
#define MAX_PAD_BUTTONS 32

struct mouse {
    char state[MAX_BUTTONS];
};

struct pad {
    char state[MAX_PADS][MAX_PAD_BUTTONS];
};

static struct mouse ms;
static struct pad pd;

void press(void)
{
    ms.state[6] = 1;
    pd.state[0][31] = 1;
}
