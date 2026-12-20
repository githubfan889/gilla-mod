# Gilla Mod — Rootless Quest APK

A rootless native C++ mod for the Unity/Il2Cpp game Gilla on Meta Quest. No root required — works as a patched APK.

## Download

Grab the latest APK from the [Releases](../../releases) page. Sideload onto your Quest with SideQuest or ADB.

## Features

All features are toggleable via the in-game menu (hold both grips to open).

| Feature | Default | Description |
|---------|---------|-------------|
| Fly (Trigger+Grip) | OFF | Hold trigger+grip on either hand to fly. Right stick = horizontal, Left stick = altitude |
| Fly Speed | 8.0 | Adjustable 2-30 |
| Speed Boost | OFF | Faster movement via maxJumpSpeed override |
| High Jump | OFF | Increased jump power |
| Wall Climber | OFF | Climb any surface |
| Long Arms | OFF | Extended arm reach |
| Always Monster | OFF | Forces you into the monster role each round |
| Monster Kills | OFF | Enables damage with any monster |
| Force Host (Dupe Fix) | ON | Claims master client so duped items are visible to everyone |
| VIP Spoof | ON | Grants VIP + staff status |
| Player ESP | OFF | See player positions |
| Monster ESP | OFF | See monster positions |
| Anti-Detection | ON | Bypasses GillaIntegrity, GillaCodeCheck, ShiftAuth (60+ hooks) |

## Controls

| Input | Action |
|-------|--------|
| **Both Grips** (hold) | Toggle mod menu |
| **Right Stick Up/Down** | Navigate menu items |
| **A Button** | Toggle selected feature |
| **Right Stick Left/Right** | Adjust slider values |
| **Trigger + Grip** (either hand) | Activate fly (when fly is enabled) |
| **Right Stick** (while flying) | Move horizontally (relative to head direction) |
| **Left Stick Up/Down** (while flying) | Move up/down (world-space, smooth) |

### Why the fly feels smooth

Horizontal movement follows your head's yaw (left/right rotation) but ignores pitch (looking up/down). Altitude is controlled separately on the left stick as pure world-space Y movement. This avoids the common problem where looking up makes you shoot upward uncontrollably.

## Installing

### From a release APK

1. Uninstall the original game first (signing key is different):
   ```
   adb uninstall com.playgilla.gilla
   ```
2. Install the modded APK:
   ```
   adb install GillaMod-HostFix.apk
   ```

Or use SideQuest to sideload.

### Building from source

Requires Android NDK r27+ and CMake 3.18+.

```bash
export ANDROID_NDK=/path/to/android-ndk-r27c

cmake -B build \
  -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK/build/cmake/android.toolchain.cmake \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-29 \
  -DANDROID_STL=c++_static \
  -DCMAKE_BUILD_TYPE=Release

cmake --build build -j$(nproc)
# Output: build/libmodkit_gilla.so
```

Then replace `lib/arm64-v8a/libmodkit_gilla.so` in the decompiled APK and rebuild with apktool.

## How the Host Fix Works

The dupe/spawning system fails for non-host players because Photon Fusion requires **State Authority** to write backpack inventory. The fix hooks `get_IsSharedModeMasterClient` and `get_IsServer` to return `true`, so the spawn logic can write inventory contents. Create/host the room yourself for guaranteed full functionality.

## Architecture

```
lib_main()                     ← .so loaded via System.loadLibrary
  └→ init_thread()             ← waits for libil2cpp.so + game classes
       ├→ il2cpp::init()       ← resolves 25+ Il2Cpp API exports
       └→ hooks::install_all()
            ├→ anti_detection   ← 60+ GillaIntegrity/CodeCheck/ShiftAuth patches
            ├→ host_fix         ← NetworkRunner authority hooks
            ├→ movement         ← Player.Update hook (fly, speed, OVRInput)
            ├→ combat           ← PickMonsters + kill permission hooks
            └→ misc             ← VIP spoof
```

No external hooking framework needed — uses a built-in ARM64 inline hook implementation.
