#include "il2cpp.h"
#include "hooks.h"
#include "menu.h"
#include <pthread.h>
#include <unistd.h>
#include <dlfcn.h>

MenuState g_menu;

// Wait for Il2Cpp to be loaded and initialized, then install hooks
static void* init_thread(void*) {
    LOGI("Gilla Mod init thread started");

    // Wait for libil2cpp.so to be loaded by Unity
    int attempts = 0;
    while (!dlopen("libil2cpp.so", RTLD_NOLOAD | RTLD_LAZY)) {
        usleep(500 * 1000); // 500ms
        if (++attempts > 60) { // 30 second timeout
            LOGE("Timed out waiting for libil2cpp.so");
            return nullptr;
        }
    }
    LOGI("libil2cpp.so detected after %d attempts", attempts);

    // Give Il2Cpp time to initialize its domain
    usleep(3000 * 1000); // 3 seconds

    // Initialize our Il2Cpp API bindings
    if (!il2cpp::init()) {
        LOGE("Il2Cpp API init failed");
        return nullptr;
    }

    // Attach to Il2Cpp thread domain
    auto* domain = il2cpp::domain_get();
    if (domain && il2cpp::thread_attach) {
        il2cpp::thread_attach(domain);
    }

    // Wait for the game to finish loading classes
    // We check if Assembly-CSharp's GillaIntegrity class is available
    int class_attempts = 0;
    while (!il2cpp::find_class("GillaIntegrity")) {
        usleep(1000 * 1000); // 1 second
        if (++class_attempts > 30) {
            LOGE("Timed out waiting for game classes");
            return nullptr;
        }
    }
    LOGI("Game classes ready after %d extra seconds", class_attempts);

    // Install all hooks
    hooks::install_all();

    LOGI("Gilla Mod v1.0 initialized successfully");
    return nullptr;
}

// Library entry point — called when the game loads our .so
__attribute__((constructor))
void lib_main() {
    LOGI("=== Gilla Mod library loaded ===");

    // Spawn init thread so we don't block the game's startup
    pthread_t thread;
    pthread_create(&thread, nullptr, init_thread, nullptr);
    pthread_detach(thread);
}
