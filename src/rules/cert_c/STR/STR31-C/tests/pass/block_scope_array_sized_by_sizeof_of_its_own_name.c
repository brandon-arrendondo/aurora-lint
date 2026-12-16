/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: PASS - a block-scope array sized by `sizeof` of its own name is
 *         read without looping
 *
 * Inside its brackets `line` is still the outer declaration of that name,
 * one in a header this scan does not read; the local is not in scope
 * until its declarator ends.
 */
void use(char *);

void read_line(void)
{
    char line[sizeof(line)];
    line[0] = '\0';
    use(line);
}
