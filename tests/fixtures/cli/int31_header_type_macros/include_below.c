#include <stddef.h>

size_t before_the_include(ULONG v)
{
    return (size_t)v;
}

#include "signed_ulong.h"

size_t after_the_include(ULONG v)
{
    return (size_t)v;
}
