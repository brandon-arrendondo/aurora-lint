/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - Register definitions under an include guard bound nothing
 *
 * A device header defines its registers one after another under its include
 * guard. Each definition is plain, and the access indexes inside the array.
 */

#ifndef REGS_H
#define REGS_H

#define REG_0 (0x0u)
#define REG_1 (0x1u)
#define REG_2 (0x2u)
#define REG_3 (0x3u)
#define REG_4 (0x4u)
#define REG_5 (0x5u)
#define REG_6 (0x6u)
#define REG_7 (0x7u)
#define REG_8 (0x8u)
#define REG_9 (0x9u)
#define REG_10 (0xau)
#define REG_11 (0xbu)
#define REG_12 (0xcu)
#define REG_13 (0xdu)
#define REG_14 (0xeu)
#define REG_15 (0xfu)
#define REG_COUNT 16

#endif

unsigned int regs[REG_COUNT];

unsigned int read_reg(void)
{
    return regs[REG_15];
}
