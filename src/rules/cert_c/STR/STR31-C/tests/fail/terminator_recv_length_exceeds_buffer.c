/*
 * Rule: STR31-C
 * Judged as a string terminator store (`buf[i] = '\0'` into a character
 * array), which STR31-C owns; ARR30-C's copy stores another character.
 * Source: testcases
 * Status: FAIL - Should trigger STR31-C violation
 */

/*
 * Rule: STR31-C - Guarantee that storage for strings has sufficient space for character data and the null terminator
 * Status: FAIL
 * Reason: recv()'s own length argument (BUFFER_SIZE + 10) exceeds
 * inputBuffer's actual size (BUFFER_SIZE), so the recv()-return-value
 * bounded-index proof must NOT apply here -- recvResult can
 * legitimately reach a value past the end of inputBuffer, and nothing else
 * guards the index.
 */

#include <sys/socket.h>

#define BUFFER_SIZE 10

void read_into_buffer(int sock)
{
    char inputBuffer[BUFFER_SIZE];
    int recvResult;

    recvResult = recv(sock, inputBuffer, BUFFER_SIZE + 10, 0);
    if (recvResult <= 0)
    {
        return;
    }
    inputBuffer[recvResult] = '\0';
}
