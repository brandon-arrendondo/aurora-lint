/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - A variadic macro hands the pointer to a callee that may
 * write through it
 *
 * `__VA_ARGS__` forwards `ifc` to `rename_iface`, whose parameter is a
 * pointer to non-const: `ifc` cannot point to const.
 */

struct iface { char name[16]; int id; };

void rename_iface(struct iface *ifc, const char *name);

#define RENAME(...) rename_iface(__VA_ARGS__)

void renamed(struct iface *ifc)
{
    RENAME(ifc, "eth1");
}
