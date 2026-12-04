/*
 * Rule: STR31-C
 * Judged as a string terminator store (`buf[i] = '\0'` into a character
 * array), which STR31-C owns; ARR30-C's copy stores another character.
 * Source: testcases
 * Status: PASS - Should NOT trigger STR31-C violation
 */

/*
 * Rule: STR31-C - Guarantee that storage for strings has sufficient space for character data and the null terminator
 * Status: PASS
 * Reason: String operations respect buffer size limits
 */

#include <stdio.h>
#include <string.h>

int main(void) {
    char buffer[32];
    char input[100];

    printf("Enter text: ");
    fgets(input, sizeof(input), stdin);

    // Safe string copy with size limit
    strncpy(buffer, input, sizeof(buffer) - 1);
    buffer[sizeof(buffer) - 1] = '\0';

    printf("Copied: %s\n", buffer);
    return 0;
}