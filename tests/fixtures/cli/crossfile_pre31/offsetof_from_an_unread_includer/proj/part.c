#define TWICE(x) ((x) + (x))
#define OFS(T, f) offsetof(T, f)
struct pair { int first; int second; };
unsigned long second_twice(void) { return TWICE(OFS(struct pair, second)); }
