/*
 * Rule: ARR30-C
 * The stores write a character other than the terminator: a terminator
 * store into a character array is STR31-C's, which has this file's
 * terminator form.
 * Source: testcases
 * Status: PASS - Should NOT trigger ARR30-C violation
 */

/*
 * Rule: ARR30-C - Do not form or use out-of-bounds pointers or array subscripts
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
    buffer[sizeof(buffer) - 1] = 'x';

    printf("Copied: %s\n", buffer);
    return 0;
}