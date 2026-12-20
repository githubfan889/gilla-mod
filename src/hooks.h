#pragma once
#include "il2cpp.h"
#include "menu.h"

namespace hooks {
    // Initialization — call after Il2Cpp is loaded and domain is ready
    void install_anti_detection();
    void install_host_fix();
    void install_movement();
    void install_combat();
    void install_spawning();
    void install_esp();
    void install_misc();

    void install_all();
}
