#pragma once
#include <atomic>

struct MenuState {
    // Movement
    std::atomic<bool> fly_enabled{false};
    std::atomic<float> fly_speed{8.0f};
    std::atomic<bool> speed_boost_enabled{false};
    std::atomic<float> speed_multiplier{2.0f};
    std::atomic<float> speed_max_jump{10.0f};
    std::atomic<bool> high_jump_enabled{false};
    std::atomic<float> jump_power{1.25f};
    std::atomic<bool> wall_climber_enabled{false};
    std::atomic<bool> long_arms_enabled{false};
    std::atomic<float> arm_reach{0.5f};
    std::atomic<float> arm_stretch{1.0f};

    // ESP
    std::atomic<bool> player_esp_enabled{false};
    std::atomic<bool> monster_esp_enabled{false};

    // Combat / Monster
    std::atomic<bool> always_monster_enabled{false};
    std::atomic<bool> monster_kills_enabled{false};

    // Spawning & Dupe
    std::atomic<bool> spawning_enabled{false};
    std::atomic<bool> filled_bags_enabled{false};

    // The host fix
    std::atomic<bool> force_host_enabled{true};

    // VIP
    std::atomic<bool> vip_spoof_enabled{true};

    // Anti-detection (always on)
    std::atomic<bool> anti_detection_enabled{true};

    // Menu state
    std::atomic<bool> menu_visible{false};
    std::atomic<int>  menu_selection{0};

    // Fly state (runtime, not user-toggled)
    std::atomic<bool> fly_active{false}; // true while trigger+grip held
};

// Menu items — each maps to a toggle or slider
struct MenuItem {
    const char* label;
    enum { TOGGLE, SLIDER } type;
    std::atomic<bool>*  bool_ptr;
    std::atomic<float>* float_ptr;
    float slider_min, slider_max, slider_step;
};

extern MenuState g_menu;

inline MenuItem g_menu_items[] = {
    {"Fly (Trigger+Grip)",     MenuItem::TOGGLE, &g_menu.fly_enabled,           nullptr, 0,0,0},
    {"Fly Speed",              MenuItem::SLIDER, nullptr,  &g_menu.fly_speed,            2.0f, 30.0f, 1.0f},
    {"Speed Boost",            MenuItem::TOGGLE, &g_menu.speed_boost_enabled,   nullptr, 0,0,0},
    {"Speed Max Jump",         MenuItem::SLIDER, nullptr,  &g_menu.speed_max_jump,       5.0f, 30.0f, 1.0f},
    {"High Jump",              MenuItem::TOGGLE, &g_menu.high_jump_enabled,     nullptr, 0,0,0},
    {"Jump Power",             MenuItem::SLIDER, nullptr,  &g_menu.jump_power,           1.0f, 5.0f, 0.25f},
    {"Wall Climber",           MenuItem::TOGGLE, &g_menu.wall_climber_enabled,  nullptr, 0,0,0},
    {"Long Arms",              MenuItem::TOGGLE, &g_menu.long_arms_enabled,     nullptr, 0,0,0},
    {"Arm Reach",              MenuItem::SLIDER, nullptr,  &g_menu.arm_reach,            0.3f, 2.0f, 0.1f},
    {"Always Monster",         MenuItem::TOGGLE, &g_menu.always_monster_enabled, nullptr, 0,0,0},
    {"Monster Kills",          MenuItem::TOGGLE, &g_menu.monster_kills_enabled,  nullptr, 0,0,0},
    {"Force Host (Dupe Fix)",  MenuItem::TOGGLE, &g_menu.force_host_enabled,    nullptr, 0,0,0},
    {"VIP Spoof",              MenuItem::TOGGLE, &g_menu.vip_spoof_enabled,     nullptr, 0,0,0},
    {"Player ESP",             MenuItem::TOGGLE, &g_menu.player_esp_enabled,    nullptr, 0,0,0},
    {"Monster ESP",            MenuItem::TOGGLE, &g_menu.monster_esp_enabled,   nullptr, 0,0,0},
};

inline constexpr int MENU_ITEM_COUNT = sizeof(g_menu_items) / sizeof(g_menu_items[0]);
