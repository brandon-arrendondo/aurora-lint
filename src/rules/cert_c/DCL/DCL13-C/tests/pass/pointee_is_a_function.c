/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger DCL13-C violation
 *
 * A parameter that points to a function is no pointer to a value: a
 * function type cannot be const-qualified. That holds when the function
 * type is a typedef, too.
 *
 * The declarations of function-pointer objects below, each between an
 * empty prefix macro and a suffix macro the parser cannot read, are not a
 * definition, and their parameters are no definition's. Read as written,
 * the parser recovers by folding all of them into the definition that
 * follows as one declarator, a function declarator applied directly to
 * another, which no C declaration is. The identifiers' lengths are part
 * of that recovery, so they are padded rather than renamed.
 */

typedef int callback_fn(int);

int run_callback(callback_fn *cb)
{
    return cb(1);
}

#define PLUGIN_API______
PLUGIN_API______ PluginCommand______ *(*Plugin_FindCommand_____)(PluginContext__ *ctx,
                                                             ...)PLUGIN_ATTR______;
PLUGIN_API______ int (*Plugin_ScheduleJob____________________)(PluginContext__ *ctx,
                                                            PluginJobCallback__________________ callback,
                                                            void *pd,
                                                            void (*free_pd)(void *)) PLUGIN_ATTR______;
PLUGIN_API______ int (*Plugin_NotifyEvent______________)(PluginContext__ *ctx,
                                                         PluginString______ *key) PLUGIN_ATTR______;
PLUGIN_API______ int (*Plugin_EventKinds___________________)(void) PLUGIN_ATTR______;
PLUGIN_API______ int (*Plugin_ClientGone_____________________)(PluginContext__ *ctx) PLUGIN_ATTR______;
PLUGIN_API______ int (*Plugin_NodeInfo_________________________)(PluginContext__ *ctx,
                                                                 uint64_t client_id,
                                                                 const char *node_id,
                                                  uint64_t *remaining,
                                                  void **data) PLUGIN_ATTR______;
PLUGIN_API______ void (*Plugin_RandomBytes_________)(unsigned char *dst, size_t len) PLUGIN_ATTR______;
PLUGIN_API______ void (*Plugin_RandomHex______________)(char *dst, size_t len) PLUGIN_ATTR______;
PLUGIN_API______ int (*Plugin_CheckPermissions________________)(PluginUser______ *user,
                                                                PluginString______ **argv,
                                                                int argc) PLUGIN_ATTR______;
static int Plugin_Init______(PluginContext__ *ctx, const char *name, int ver, int apiver) {
    return plugin_register(ctx, name, ver, apiver);
}
