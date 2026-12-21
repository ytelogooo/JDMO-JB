/*
 * JDMO-JB - GoldHEN plugin that brings Just Dance 2021 (CUSA23976) online on the JDMO
 * community server and lets the Just Dance Controller app pair with it.
 *
 * Both parts run inside the game process:
 *   jdmo_npfix/  online sign-in, logs to /data/jdmo_npfix.log
 *   jdpair/      phone pairing, logs to /data/jdpair.log
 *                (turned off when /data/jdmo_nopair exists)
 */

#include "plugin_common.h"
#include "jdmo_jb.h"

attr_public const char *g_pluginName = "jdmo_jb";
attr_public const char *g_pluginDesc = "JDMO online play and phone pairing for Just Dance 2021";
attr_public const char *g_pluginAuth = "JDMO-JB";
attr_public uint32_t g_pluginVersion = 0x00000132;

int32_t attr_public plugin_load(int32_t argc, const char *argv[]) {
    (void)argc;
    (void)argv;
    npfix_start();
    jdpair_start();
    return 0;
}

int32_t attr_public plugin_unload(int32_t argc, const char *argv[]) {
    (void)argc;
    (void)argv;
    npfix_stop();
    return 0;
}

s32 attr_public module_start(s64 argc, const void *args) {
    (void)argc;
    (void)args;
    return 0;
}

s32 attr_public module_stop(s64 argc, const void *args) {
    (void)argc;
    (void)args;
    return 0;
}
