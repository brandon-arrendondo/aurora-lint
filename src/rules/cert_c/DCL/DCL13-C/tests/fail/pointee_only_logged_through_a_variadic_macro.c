/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - The pointee is only read by a variadic logging macro
 * Expect: count=2
 *
 * A variadic macro's arguments past its named parameters are the variadic
 * one: a definition that drops them (`do { } while (0)`), in either
 * spelling, reads nothing it could write.
 */

#define log_gnu(args...) do { } while (0)
#define log_c99(fmt, ...) do { } while (0)

struct iface { char name[16]; int id; };

void dropped_gnu(struct iface *ifc) /* Expect: here */
{
    log_gnu("up %s", ifc->name);
}

void dropped_c99(struct iface *ifc) /* Expect: here */
{
    log_c99("up %s", ifc->name);
}
