# KernelSU OWW221 ARM32 Fork

基于 **KernelSU v3.3.1** 的 OWW221 / A.291 ARM32 移植，默认开发分支为 `oww221-arm32`。

配套目标：

* OPPO Watch 4 Pro（OWW221）
* Android 11 / API 30
* 内核 `5.4.210-perf-g2b07cefb1d91`
* ARMv7 32 位，无可用 `CONFIG_KPROBES`
* GhostLock 取得临时 root 后的 KernelSU late-load

本仓库包含 ARM32 LKM、KSUD 和 Manager 的源码修改，不包含预编译 LKM、KSUD、BusyBox 或 APK。

> **这不是官方 KernelSU 发布，也不使用官方 KernelSU 签名。**
>
> **安全警告：本 fork 全局取消 Manager 签名校验。任何签名者签发的、包名为 `me.weishu.kernelsu` 的 APK 都可能被识别为 Manager。请务必安装自己构建或明确可信来源的 Manager。**
>
> 本方案并非持久化Root实现，需配套使用ghostlock提权越狱。

## 实现原理

### 1. ARM32 no-KPROBES syscall hook

目标内核没有可用的 KPROBES 路径，因此本 fork 不使用 ARM64 的 `sys_enter` dispatcher 重定向，而是在 ARM32 上直接修改 syscall table 对应槽位。

表项替换由 `stop_machine` 序列化，避免替换过程中的并发修改。

实现位于：

```text
kernel/hook/arm/syscall\_hook.c
kernel/hook/arm/patch\_memory.c
```

### 2. Linux 5.4 / ARM32 兼容

移植同时调整了：

* ARM32 syscall ABI 和寄存器/参数传递；
* Linux 5.4 的 hook、SELinux、seccomp、supercall 和 sucompat 兼容路径；
* `/system/bin/su`、exec 以及原始 syscall 转发；
* late-load 所需的 KSUD / LKM 集成。

LKM 作为 external module 构建。目标 release、vermagic 和 MODVERSIONS CRC 必须与真实 A.291 内核一致，不建议使用相近版本的 ARM64 或 ARM32 内核产物。

### 3. Manager 识别：同时 hook 两种 setresuid

ARM32 同时存在：

* `__NR_setresuid = 164`
* `__NR_setresuid32 = 208`

Android ARM32 bionic/zygote 实际使用后者。仅 hook 164 会导致 Manager 已获得 root，却没有完成 `[ksu_driver]` fd 安装和 Manager 身份初始化。

本 fork 在 ARM32 上同时注册 164 和 208；其他架构保持原有路径。

### 4. KSUD late-load

GhostLock root handoff 调用 Manager 中的 `libksud.so`，通过 `/data/adb/late-load.d` 加载 LKM 并完成用户空间初始化。LKM 和 GhostLock resident victim 是当前方案的预期驻留状态；重启后需要重新执行 handoff。

### 5. ARM32 BusyBox 与模块脚本

上游 KSUD 的 `/data/adb/ksu/bin/busybox` 由内嵌资产释放。因此ARM32 移植必须同时移植对应架构的Busybox。

本 fork 使用 Magisk v30.4 官方 APK 中的 ARMv7 BusyBox：

```text
lib/armeabi-v7a/libbusybox.so
```

`scripts/prepare_arm32_assets.py` 校验 Magisk APK 和 BusyBox SHA-256，并准备 KSUD 资产。KSUD 启动/安装时再释放到：

```text
/data/adb/ksu/bin/busybox
```

late-load 脚本和模块安装脚本统一通过 `busybox sh` 执行。

## 编译总览

需要分别完成：

```text
精确 A.291 kernel build tree
    ↓
ARM32 kernelsu.ko
    ↓ + 经验证的 ARM32 BusyBox
assets.json / prepare\_arm32\_assets.py
    ↓
ARM32 KSUD
    ↓ 复制为 libksud.so
ARM32 KernelSU Manager APK
```

### 环境

推荐 Linux 。

* JDK 21 或更新版本；当前 Gradle 9.7.1 环境可使用 JDK 25
* Android SDK / Build Tools 37
* Manager 声明的 NDK `29.0.14206865`
* 已验证的 KSUD/LKM 交叉构建 NDK `28.2.13676358`
* Rust / rustup，目标 `armv7-linux-androideabi`
* Python 3、GNU Make、Clang/LLVM 和 `arm-linux-gnueabi-` 工具前缀

设置基础环境：

```bash
export ANDROID\_HOME=/path/to/android-sdk
export ANDROID\_NDK\_HOME="$ANDROID\_HOME/ndk/28.2.13676358"
rustup target add armv7-linux-androideabi
```

克隆并选择分支：

```bash
git clone https://github.com/wushidia/KernelSU.git
cd KernelSU
git checkout oww221-arm32
```

## 1. 构建精确 A.291 LKM

首先需要准备与设备完全匹配的 A.291 kernel build tree，包括正确的：

* kernel release；
* `.config` 与 generated headers；
* `Module.symvers` / MODVERSIONS CRC；
* ARM32 交叉编译配置。

**本仓库不包含这份设备专用构建树。** 如果缺少精确配置或 CRC，仅编译出 `.ko` 无法保证加载。

设构建树位于 `/path/to/a291-kernel-build`：

```bash
export PATH="$ANDROID\_NDK\_HOME/toolchains/llvm/prebuilt/linux-x86\_64/bin:$PATH"

make -C /path/to/a291-kernel-build \\
  M="$PWD/kernel" \\
  ARCH=arm \\
  CROSS\_COMPILE=arm-linux-gnueabi- \\
  LLVM=1 LLVM\_IAS=1 \\
  CONFIG\_KSU\_DISABLE\_SELINUX\_HIDE=y \\
  KBUILD\_MODPOST\_WARN=1 \\
  -j1 modules
```

输出：

```text
kernel/kernelsu.ko
```

检查 vermagic：

```bash
modinfo kernel/kernelsu.ko | grep vermagic
```

必须对应：

```text
5.4.210-perf-g2b07cefb1d91 SMP preempt mod_unload modversions ARMv7 p2v8
```

## 2. 准备 BusyBox 与 LKM 资产

在线下载并校验固定 Magisk v30.4 APK，同时复制并校验刚才构建的 LKM：

```bash
python3 scripts/prepare\_arm32\_assets.py \\
  --kernelsu-ko "$PWD/kernel/kernelsu.ko"
```

如果已经下载了哈希匹配的 `Magisk-v30.4.apk`，可离线执行：

```bash
python3 scripts/prepare\_arm32\_assets.py \\
  --magisk-apk /path/to/Magisk-v30.4.apk \\
  --kernelsu-ko "$PWD/kernel/kernelsu.ko"
```

生成以下本地忽略文件，不应提交：

```text
userspace/ksud/bin/arm/busybox
userspace/ksud/bin/arm/a291\_kernelsu.ko
```

ARM32 KSUD 构建会检查这两个文件，缺少时直接报错，避免生成资产不完整的 KSUD。

## 3. 构建 ARM32 KSUD

```bash
export NDK\_BIN="$ANDROID\_NDK\_HOME/toolchains/llvm/prebuilt/linux-x86\_64/bin"
export NDK\_SYSROOT="$ANDROID\_NDK\_HOME/toolchains/llvm/prebuilt/linux-x86\_64/sysroot"
export PATH="$NDK\_BIN:$PATH"
export CARGO\_BUILD\_JOBS=1

export CARGO\_TARGET\_ARMV7\_LINUX\_ANDROIDEABI\_LINKER="$NDK\_BIN/armv7a-linux-androideabi30-clang"
export CC\_armv7\_linux\_androideabi="$NDK\_BIN/armv7a-linux-androideabi30-clang"
export CXX\_armv7\_linux\_androideabi="$NDK\_BIN/armv7a-linux-androideabi30-clang++"
export AR\_armv7\_linux\_androideabi="$NDK\_BIN/llvm-ar"
export BINDGEN\_EXTRA\_CLANG\_ARGS\_armv7\_linux\_androideabi="--sysroot=$NDK\_SYSROOT -I$NDK\_SYSROOT/usr/include/arm-linux-androideabi"

cargo build -p ksud --release --target armv7-linux-androideabi
```

输出：

```text
target/armv7-linux-androideabi/release/ksud
```

格式检查：

```bash
cargo fmt --check
```

## 4. 构建 ARM32 Manager

将 KSUD 按 Manager 既有资产契约复制为 `libksud.so`：

```bash
mkdir -p manager/app/src/main/jniLibs/armeabi-v7a
cp target/armv7-linux-androideabi/release/ksud \\
  manager/app/src/main/jniLibs/armeabi-v7a/libksud.so
```

Debug 构建：

```bash
cd manager
./gradlew :app:assembleDebug \\
  -PKSU\_ABIS=armeabi-v7a \\
  --no-daemon --max-workers=1
```

输出目录：

```text
manager/app/build/outputs/apk/debug/
```

Release 构建：

```bash
./gradlew :app:assembleRelease \\
  -PKSU\_ABIS=armeabi-v7a \\
  --no-daemon --max-workers=1
```

Release 签名可通过 Gradle 属性 `KEYSTORE_FILE`、`KEYSTORE_PASSWORD`、`KEY_ALIAS`、`KEY_PASSWORD` 提供。

Manager 输出仍使用包名 `me.weishu.kernelsu` 。

## 主要上游与参考

* **KernelSU v3.3.1**：LKM、KSUD、Manager、supercall 和模块系统基础  
https://github.com/tiann/KernelSU
* **Magisk**：与 KernelSU 资产契约兼容的 ARMv7 BusyBox 来源  
https://github.com/topjohnwu/Magisk
* **GhostLock OWW221 ARM32 Edition**：临时 root 与 late-load 配套实现  
https://github.com/wushidia/oppo-oww221-cve
* **OnePlus SW5100 Linux 5.4 内核源码**：ARM32 内核代码结构对照  
https://github.com/MlgmXyysd/android_kernel_msm-5.4_oneplus_sw5100
* **OnePlus SW5100 内核模块与设备树**：模块和设备树对照  
https://github.com/MlgmXyysd/android_kernel_modules_and_devicetree_oneplus_sw5100

