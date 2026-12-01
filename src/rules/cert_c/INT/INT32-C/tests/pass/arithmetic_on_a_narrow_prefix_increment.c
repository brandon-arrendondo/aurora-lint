/*
 * Rule: INT32-C
 * Source: regression
 * Status: PASS - arithmetic on the value a prefix increment or decrement stores in a narrow type cannot overflow int
 * Settings: data_model=lp64
 *
 * `++c` is `c += 1` (C11 6.5.3.1p2): its value is the one stored back in
 * `c`, a value of `c`'s own type, which promotes to int before the next
 * operation. However that store converts, the result is in the type's
 * range, and no sum, difference or product of it with a small constant
 * leaves int. That range is known where the data model fixes the width
 * of `char` and `short`; under ISO C's widths alone it is not.
 *
 * The operands here are unsigned, so the increment itself is no concern
 * of this rule's. A signed one can be: its result may not fit back in its
 * operand, the store tests/fail/narrow_prefix_increment_past_its_type.c
 * reports, while the arithmetic on what was stored still cannot overflow.
 */
#include <stdint.h>

int sum(unsigned char c)
{
    return ++c + 1;
}

int product(uint8_t c)
{
    return (++c) * 1000;
}
