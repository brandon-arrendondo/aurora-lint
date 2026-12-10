int track(const char *member);
#define offsetof(T, m) ((unsigned long)track(#m))
