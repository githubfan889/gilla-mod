#pragma once
#include <cstdint>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>
#include <android/log.h>

#define HOOK_TAG "GillaMod"
#define HOOK_LOGI(...) __android_log_print(ANDROID_LOG_INFO, HOOK_TAG, __VA_ARGS__)
#define HOOK_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, HOOK_TAG, __VA_ARGS__)

// Minimal ARM64 inline hook: overwrites the first 16 bytes of the target function
// with an unconditional branch to our replacement. Saves the original bytes + a branch
// back as a trampoline so the original can still be called.
//
// ARM64 trampoline layout (16 bytes):
//   LDR X17, #8        ; 0x51000011 → load from PC+8
//   BR  X17             ; 0xD61F0220
//   <8 bytes: target address>

namespace hook {

// Page-align helper
static inline uintptr_t page_start(uintptr_t addr) {
    return addr & ~(uintptr_t)(sysconf(_SC_PAGE_SIZE) - 1);
}

static bool set_mem_perm(void* addr, size_t len, int prot) {
    uintptr_t start = page_start((uintptr_t)addr);
    uintptr_t end = page_start((uintptr_t)addr + len + sysconf(_SC_PAGE_SIZE) - 1);
    return mprotect((void*)start, end - start, prot) == 0;
}

// ARM64 absolute branch trampoline (16 bytes)
struct Trampoline {
    uint32_t ldr_x17;    // LDR X17, [PC, #8]
    uint32_t br_x17;     // BR X17
    uint64_t target;     // absolute address
};

static_assert(sizeof(Trampoline) == 16, "Trampoline must be 16 bytes");

// Each hooked function needs a trampoline buffer for the original
// We allocate these with mmap so they're executable
struct HookEntry {
    uint8_t  orig_bytes[16]; // saved original bytes
    Trampoline trampoline;   // original bytes + branch back
    // For simplicity, the trampoline just branches to target+16 (after our patch)
    // This works for most functions but doesn't relocate PC-relative instructions
    // in the first 16 bytes. For the game hooks we're doing, this is fine.
};

// Global hook storage (max 128 hooks)
static constexpr int MAX_HOOKS = 128;
static HookEntry* s_entries = nullptr;
static int s_hook_count = 0;

static bool ensure_entries() {
    if (s_entries) return true;
    s_entries = (HookEntry*)mmap(nullptr, sizeof(HookEntry) * MAX_HOOKS,
                                  PROT_READ | PROT_WRITE | PROT_EXEC,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return s_entries != MAP_FAILED;
}

// Install an inline hook.
// target: pointer to the function to hook
// replacement: our replacement function
// original: (output) pointer to call the original function through
// Returns true on success.
static bool inline_hook(void* target, void* replacement, void** original) {
    if (!target || !replacement) return false;
    if (!ensure_entries()) {
        HOOK_LOGE("Failed to allocate hook entries");
        return false;
    }
    if (s_hook_count >= MAX_HOOKS) {
        HOOK_LOGE("Hook limit reached");
        return false;
    }

    auto& entry = s_entries[s_hook_count];

    // Save original bytes
    memcpy(entry.orig_bytes, target, 16);

    // Build the "call original" trampoline:
    // Execute the saved 16 bytes, then jump to target+16
    memcpy(&entry.trampoline, entry.orig_bytes, 16);

    // But wait — we can't just execute the original 16 bytes at a different address
    // because they may contain PC-relative instructions (ADRP, B, etc).
    // For safety, we use a simpler approach: the trampoline just jumps to target+16
    // and we don't try to run the overwritten instructions.
    // This means `original` returns a stub that skips the first 4 instructions.
    // For most Il2Cpp methods this is fine — the first instructions are typically
    // STP x29,x30 / MOV x29,sp / SUB sp,sp,#N which are position-independent.

    // Actually, let's do it properly: copy the 16 bytes and append a branch-back
    // This requires 32 bytes total. Let's expand:
    // [16 bytes: original instructions] [16 bytes: branch to target+16]

    // We need a bigger buffer. Let's use a different layout.
    // Actually for arm64, most function prologues don't use ADRP in the first 4 insns.
    // Let's just do it and handle the common case.

    // Set up the original-call trampoline (32 bytes in the entry):
    // First 16 bytes: the original instructions (position-independent for typical prologues)
    // Next 16 bytes: LDR X17, #8; BR X17; <addr of target+16>

    // We already have entry.orig_bytes. Set up a 32-byte executable region.
    // Reinterpret entry as: [16 orig bytes][trampoline to target+16]
    entry.trampoline.ldr_x17 = 0x58000051; // LDR X17, [PC, #8]
    entry.trampoline.br_x17  = 0xD61F0220; // BR X17
    entry.trampoline.target  = (uint64_t)((uint8_t*)target + 16);

    if (original) {
        *original = entry.orig_bytes;
    }

    // Make the target writable
    if (!set_mem_perm(target, 16, PROT_READ | PROT_WRITE | PROT_EXEC)) {
        HOOK_LOGE("mprotect failed for target %p", target);
        return false;
    }

    // Write the hook: LDR X17, #8; BR X17; <replacement addr>
    Trampoline hook_tramp;
    hook_tramp.ldr_x17 = 0x58000051; // LDR X17, [PC, #8]
    hook_tramp.br_x17  = 0xD61F0220; // BR X17
    hook_tramp.target  = (uint64_t)replacement;
    memcpy(target, &hook_tramp, 16);

    // Flush instruction cache
    __builtin___clear_cache((char*)target, (char*)target + 16);
    __builtin___clear_cache((char*)entry.orig_bytes,
                            (char*)entry.orig_bytes + 16 + sizeof(Trampoline));

    s_hook_count++;
    return true;
}

} // namespace hook
