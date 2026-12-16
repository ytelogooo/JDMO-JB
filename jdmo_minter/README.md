# jdmo_minter — JDMO console login app

Builds `jdmo_minter.pkg`. The console becomes its own authenticator: a one-time Hub token
bootstraps a passkey kept on the console, which mints a fresh JDMO ticket on every launch
(no PC/captcha after setup). With `OO_PS4_TOOLCHAIN` set:

```
build.bat   ::-> IV0000-JDMO00100_00-JDMOMINTER000100.pkg
```

`sce_sys/` and `sce_module/` here are the build assets (icon, right.sprx, libc/libSceFios2 PRX
modules) the package needs. See [../docs/TUTORIAL.md](../docs/TUTORIAL.md) for setup/use.
