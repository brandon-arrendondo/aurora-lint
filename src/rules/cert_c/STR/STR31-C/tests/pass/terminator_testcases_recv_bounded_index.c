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
 * Reason: recvResult is the return value of recv(sock, inputBuffer,
 * BUFFER_SIZE - 1, 0) -- a call whose length argument was given against
 * this exact buffer. recv()'s return value can never exceed that length
 * argument, so inputBuffer[recvResult] is safe by construction even
 * though no runtime bounds check guards the index itself.
 * Modeled on the Juliet CWE-789/121/122/124/126/127 socket
 * connect/listen boilerplate this pattern is shared by verbatim.
 */

#include <sys/socket.h>

#define BUFFER_SIZE 100

void read_into_buffer(int sock)
{
    char inputBuffer[BUFFER_SIZE];
    int recvResult;

    do
    {
        recvResult = recv(sock, inputBuffer, BUFFER_SIZE - 1, 0);
        if (recvResult <= 0)
        {
            break;
        }
        inputBuffer[recvResult] = '\0';
    }
    while (0);
}
