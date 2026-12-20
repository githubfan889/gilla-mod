#include "hooks.h"
#include "dobby.h"
#include <cstdlib>
#include <cmath>

// ============================================================================
// Helper: hook an Il2Cpp method by class name + method name
// ============================================================================
static bool hook_method(const char* class_name, const char* method_name, int param_count,
                        void* replacement, void** original) {
    auto* klass = il2cpp::find_class(class_name);
    if (!klass) {
        LOGE("hook_method: class %s not found", class_name);
        return false;
    }
    void* ptr = il2cpp::get_method_ptr(klass, method_name, param_count);
    if (!ptr) {
        LOGE("hook_method: %s.%s/%d not found", class_name, method_name, param_count);
        return false;
    }
    if (DobbyHook(ptr, replacement, original) != 0) {
        LOGE("hook_method: DobbyHook failed for %s.%s", class_name, method_name);
        return false;
    }
    LOGI("Hooked %s.%s/%d @ %p", class_name, method_name, param_count, ptr);
    return true;
}

static bool hook_method(const char* cls, const char* meth, int pc, void* repl) {
    void* orig = nullptr;
    return hook_method(cls, meth, pc, repl, &orig);
}

// ============================================================================
// Generic return hooks
// ============================================================================
static void* hook_return_null(void* self, ...) { return nullptr; }
static bool  hook_return_false(void* self, ...) { return false; }
static bool  hook_return_true(void* self, ...) { return true; }
static int   hook_return_zero(void* self, ...) { return 0; }
static int   hook_return_neg1(void* self, ...) { return -1; }
static void  hook_noop(void* self, ...) { }
static int   hook_integrity_get_result(void* self) { return 2; }
static void* hook_return_empty_string(void* self) { return il2cpp::string_new(""); }

static bool hook_is_locked_out(void* self, int32_t* out_flags) {
    if (out_flags) *out_flags = 0;
    return false;
}

static Il2CppObject* s_clean_result = nullptr;
static Il2CppClass*  s_result_class = nullptr;

static void* hook_code_check(void* self, void* a, void* b, void* c, void* d, void* e, void* f, void* g) {
    if (!s_clean_result && s_result_class) {
        s_clean_result = il2cpp::object_new(s_result_class);
        auto* ctor = il2cpp::find_method(s_result_class, ".ctor", 0);
        if (ctor) il2cpp::invoke(ctor, s_clean_result);
    }
    return s_clean_result;
}


// ============================================================================
// ANTI-DETECTION
// ============================================================================
void hooks::install_anti_detection() {
    if (!g_menu.anti_detection_enabled) return;

    const char* str_getters[] = {
        "get_FridaFiles", "get_FridaThreads", "get_InjectDirs", "get_Injected",
        "get_LibcHookSpots", "get_GlibThreads", "get_NativeLibs",
        "get_RootApps", "get_RootActivities", "get_RootPaths",
        "get_CheatApps", "get_CheatActivities", "get_MetaApps",
        "get_MetaLibs", "get_StoreInstallers"
    };
    for (auto& name : str_getters)
        hook_method("GillaIntegrity", name, 0, (void*)hook_return_null);

    const char* int_getters[] = { "get_FridaPorts", "get_DebuggerPorts", "get_WatchPorts" };
    for (auto& name : int_getters)
        hook_method("GillaIntegrity", name, 0, (void*)hook_return_null);

    const char* null_methods_0[] = {
        "RootPath", "FridaThread", "FridaServer", "Tracer", "AdbOverWifi",
        "DebuggerServer", "GlibThread", "BridgeFinding", "BridgeRan", "LiveFinding",
        "ForeignFinding", "get_LiveRefusal", "ObbOpen", "get_CheatAppFound",
        "get_Codes", "get_Status", "get_Latest", "get_Message",
        "ThinKnob", "ArrangeOrder", "FridaThreadLive", "LiveMapsFinding",
        "MetaCopyFinding", "JavaDebugger", "StartHookFinding"
    };
    for (auto& name : null_methods_0)
        hook_method("GillaIntegrity", name, 0, (void*)hook_return_null);

    struct { const char* name; int params; } null_methods_n[] = {
        {"MagiskMountIn",1}, {"Frida",1}, {"GlibThreadIn",1}, {"TracerIn",1},
        {"InjectedIn",1}, {"InjectedIn",2}, {"StrayLibIn",2},
        {"LibcHooked",2}, {"CodeHooks",3}, {"FridaThreadIn",1},
        {"LibcHookedLive",2}, {"InjectPathIn",1}, {"InjectPathIn",2},
        {"MapsFindingByLines",1}, {"ObbToTell",1}, {"SoPathIn",1},
        {"CheatAppName",1}, {"CheatAppName",2}, {"SmoothList",2},
        {"ShowCone",2}, {"NudgeNode",5}, {"ShiftFlare",1}, {"ForeignSince",2},
    };
    for (auto& m : null_methods_n)
        hook_method("GillaIntegrity", m.name, m.params, (void*)hook_return_null);

    hook_method("GillaIntegrity", "get_Result", 0, (void*)hook_integrity_get_result);
    hook_method("GillaIntegrity", "get_Done", 0, (void*)hook_return_true);
    hook_method("GillaIntegrity", "get_Cleared", 0, (void*)hook_return_true);
    hook_method("GillaIntegrity", "PortOpen", 1, (void*)hook_return_false);
    hook_method("GillaIntegrity", "OpenOf", 1, (void*)hook_return_neg1);
    hook_method("GillaIntegrity", "CodeCheckDue", 0, (void*)hook_return_false);
    hook_method("GillaIntegrity", "InOwnFolders", 2, (void*)hook_return_true);
    hook_method("GillaIntegrity", "MetaLibAt", 4, (void*)hook_return_false);
    hook_method("GillaIntegrity", "Installed", 2, (void*)hook_return_false);
    hook_method("GillaIntegrity", "Fail", 3, (void*)hook_noop);
    hook_method("GillaIntegrity", "TellOwner", 2, (void*)hook_noop);
    hook_method("GillaIntegrity", "CheckApk", 0, (void*)hook_noop);
    hook_method("GillaIntegrity", "RefuseLive", 2, (void*)hook_noop);
    hook_method("GillaIntegrity", "CheckLaunchers", 2, (void*)hook_noop);

    auto* code_check = il2cpp::find_class("GillaCodeCheck");
    if (code_check) {
        void* iter = nullptr;
        while (auto* nested = il2cpp::class_get_nested_types(code_check, &iter)) {
            if (strcmp(il2cpp::class_get_name(nested), "Result") == 0) {
                s_result_class = nested;
                break;
            }
        }
        hook_method("GillaCodeCheck", "Check", 7, (void*)hook_code_check);
        hook_method("GillaCodeCheck", "CheckThisGame", 2, (void*)hook_code_check);
        hook_method("GillaCodeCheck", "FridaHooks", 8, (void*)hook_return_null);
        hook_method("GillaCodeCheck", "LibcHooksInThisGame", 6, (void*)hook_return_null);
        hook_method("GillaCodeCheck", "EntriesChanged", 6, (void*)hook_return_null);
        hook_method("GillaCodeCheck", "TrimPalmBadge", 5, (void*)hook_return_null);

        const char* obf_checks[][2] = {
            {"HideArcGauge","7"}, {"RoundGroupPair","2"}, {"LevelFrame","2"},
            {"PairNode","2"}, {"ClampFog","2"}, {"PruneIndexShape","2"},
            {"SkipOffset","2"}, {"HoldArc","2"}, {"DropCone","2"},
            {"KeepOffsetGrip","2"}, {"LerpGroupPulse","2"}, {"ScaleFogLine","7"},
        };
        for (auto& p : obf_checks)
            hook_method("GillaCodeCheck", p[0], atoi(p[1]), (void*)hook_code_check);
    }

    hook_method("ShiftAuth", "AnchorArc", 0, (void*)hook_return_false);
    hook_method("ShiftAuth", "PickBonesBuffer", 0, (void*)hook_return_empty_string);
    hook_method("ShiftAuth", "TrimBounds", 0, (void*)hook_return_empty_string);
    hook_method("ShiftAuth", "RefreshGlow", 1, (void*)hook_return_false);
    hook_method("ShiftAuth", "WarmOutline", 1, (void*)hook_is_locked_out);
    hook_method("ShiftAuth", "IsLockedOut", 1, (void*)hook_is_locked_out);
    hook_method("ShiftAuth", "HasNativeHook", 0, (void*)hook_return_false);
    hook_method("ShiftAuth", "HasModLoader", 0, (void*)hook_return_false);
    hook_method("ShiftAuth", "MapsHooked", 0, (void*)hook_return_zero);
    hook_method("ShiftAuth", "IsDebuggableBuild", 0, (void*)hook_return_false);
    hook_method("ShiftAuth", "Tampered", 0, (void*)hook_return_false);
    hook_method("ShiftAuth", "SelfCheck", 0, (void*)hook_return_empty_string);
    hook_method("ShiftAuth", "NativeSignals", 0, (void*)hook_return_null);
    hook_method("ShiftAuth", "TamperedWhy", 0, (void*)hook_return_null);

    auto* anti_cheat = il2cpp::find_class("GillaAntiCheat");
    if (anti_cheat) {
        auto* f_reports = il2cpp::class_get_field_from_name(anti_cheat, "ReportsEnabled");
        auto* f_kick    = il2cpp::class_get_field_from_name(anti_cheat, "KickOnDetect");
        auto* f_strikes = il2cpp::class_get_field_from_name(anti_cheat, "Strikes");
        bool  val_false = false;
        int   val_zero  = 0;
        if (f_reports) il2cpp::field_static_set_value(f_reports, &val_false);
        if (f_kick)    il2cpp::field_static_set_value(f_kick, &val_false);
        if (f_strikes) il2cpp::field_static_set_value(f_strikes, &val_zero);
        hook_method("GillaAntiCheat", "get_Enabled", 0, (void*)hook_return_false);
        hook_method("GillaAntiCheat", "IsTampered", 0, (void*)hook_return_false);
        hook_method("GillaAntiCheat", "Disable", 0, (void*)hook_noop);
    }

    hook_method("GillaMarks", "BakeArea", 0, (void*)hook_return_null);
    LOGI("Anti-detection hooks installed");
}


// ============================================================================
// HOST FIX
// ============================================================================
static void* (*orig_get_IsSharedModeMasterClient)(void* self) = nullptr;
static bool hook_get_IsSharedModeMasterClient(void* self) {
    if (g_menu.force_host_enabled) return true;
    return (bool)orig_get_IsSharedModeMasterClient(self);
}

static void* (*orig_get_IsServer)(void* self) = nullptr;
static bool hook_get_IsServer(void* self) {
    if (g_menu.force_host_enabled) return true;
    return (bool)orig_get_IsServer(self);
}

void hooks::install_host_fix() {
    hook_method("Fusion.NetworkRunner", "get_IsSharedModeMasterClient", 0,
                (void*)hook_get_IsSharedModeMasterClient, (void**)&orig_get_IsSharedModeMasterClient);
    hook_method("Fusion.NetworkRunner", "get_IsServer", 0,
                (void*)hook_get_IsServer, (void**)&orig_get_IsServer);
    LOGI("Host fix installed");
}


// ============================================================================
// MOVEMENT — Fly (Trigger+Grip), Speed Boost, High Jump
// ============================================================================

// Cached method/field pointers (resolved once)
static Il2CppClass* s_player_class = nullptr;
static Il2CppFieldInfo* s_f_max_jump = nullptr;
static Il2CppFieldInfo* s_f_body_collider = nullptr;  // Rigidbody via bodyCollider
static const Il2CppMethodInfo* s_m_get_gravity = nullptr;
static const Il2CppMethodInfo* s_m_set_velocity = nullptr;
static const Il2CppMethodInfo* s_m_get_velocity = nullptr;
static const Il2CppMethodInfo* s_m_set_use_gravity = nullptr;

// Unity math helpers via Il2Cpp
static Il2CppClass* s_transform_class = nullptr;
static Il2CppClass* s_rigidbody_class = nullptr;
static const Il2CppMethodInfo* s_m_get_forward = nullptr;
static const Il2CppMethodInfo* s_m_get_right = nullptr;
static const Il2CppMethodInfo* s_m_get_up = nullptr;
static const Il2CppMethodInfo* s_m_camera_main = nullptr;
static const Il2CppMethodInfo* s_m_camera_get_transform = nullptr;

// OVRInput for Quest controller input
static Il2CppClass* s_ovrinput_class = nullptr;
static const Il2CppMethodInfo* s_m_ovr_get_bool = nullptr;    // OVRInput.Get(Button)
static const Il2CppMethodInfo* s_m_ovr_get_axis2d = nullptr;  // OVRInput.Get(Axis2D)

// Unity Vector3 struct (passed by value in Il2Cpp as 3 floats)
struct Vector3 {
    float x, y, z;
    Vector3 operator+(const Vector3& o) const { return {x+o.x, y+o.y, z+o.z}; }
    Vector3 operator*(float s) const { return {x*s, y*s, z*s}; }
};

struct Vector2 { float x, y; };

static bool s_fly_methods_resolved = false;

static void resolve_fly_methods() {
    if (s_fly_methods_resolved) return;

    s_rigidbody_class = il2cpp::find_class("UnityEngine.Rigidbody");
    if (s_rigidbody_class) {
        s_m_set_velocity = il2cpp::find_method(s_rigidbody_class, "set_velocity_Injected", 1);
        s_m_get_velocity = il2cpp::find_method(s_rigidbody_class, "get_velocity_Injected", 1);
        s_m_set_use_gravity = il2cpp::find_method(s_rigidbody_class, "set_useGravity", 1);
        if (!s_m_set_velocity)
            s_m_set_velocity = il2cpp::find_method(s_rigidbody_class, "set_velocity", 1);
        if (!s_m_get_velocity)
            s_m_get_velocity = il2cpp::find_method(s_rigidbody_class, "get_velocity", 0);
    }

    auto* camera_class = il2cpp::find_class("UnityEngine.Camera");
    if (camera_class) {
        s_m_camera_main = il2cpp::find_method(camera_class, "get_main", 0);
    }

    auto* component_class = il2cpp::find_class("UnityEngine.Component");
    if (component_class) {
        s_m_camera_get_transform = il2cpp::find_method(component_class, "get_transform", 0);
    }

    s_transform_class = il2cpp::find_class("UnityEngine.Transform");
    if (s_transform_class) {
        s_m_get_forward = il2cpp::find_method(s_transform_class, "get_forward", 0);
        s_m_get_right   = il2cpp::find_method(s_transform_class, "get_right", 0);
        s_m_get_up      = il2cpp::find_method(s_transform_class, "get_up", 0);
    }

    // OVRInput for Quest controller buttons and axes
    s_ovrinput_class = il2cpp::find_class("OVRInput");
    if (s_ovrinput_class) {
        // OVRInput.Get(Button button, Controller controller = Active) -> bool
        s_m_ovr_get_bool = il2cpp::find_method(s_ovrinput_class, "Get", 2);
        if (!s_m_ovr_get_bool)
            s_m_ovr_get_bool = il2cpp::find_method(s_ovrinput_class, "Get", 1);

        // OVRInput.Get(Axis2D axis, Controller controller = Active) -> Vector2
        s_m_ovr_get_axis2d = il2cpp::find_method(s_ovrinput_class, "Get", 2);
    }

    s_fly_methods_resolved = true;
    LOGI("Fly methods resolved: rb=%p cam=%p ovr=%p", s_rigidbody_class, s_m_camera_main, s_ovrinput_class);
}

// OVRInput.Button enum values
static constexpr int OVR_Button_PrimaryHandTrigger  = 0x20000000; // Grip
static constexpr int OVR_Button_PrimaryIndexTrigger  = 0x10000000; // Trigger
static constexpr int OVR_Button_SecondaryHandTrigger = 0x04000000;
static constexpr int OVR_Button_SecondaryIndexTrigger= 0x02000000;
static constexpr int OVR_Button_One                  = 0x00000001; // A/X
static constexpr int OVR_Button_Two                  = 0x00000002; // B/Y
static constexpr int OVR_Button_Three                = 0x00000100; // X on left
static constexpr int OVR_Button_Four                 = 0x00000200; // Y on left

// OVRInput.Axis2D enum values
static constexpr int OVR_Axis2D_PrimaryThumbstick    = 0x00000001; // Left stick
static constexpr int OVR_Axis2D_SecondaryThumbstick  = 0x00000002; // Right stick

// OVRInput.Controller enum values
static constexpr int OVR_Controller_LTouch  = 0x01;
static constexpr int OVR_Controller_RTouch  = 0x02;
static constexpr int OVR_Controller_Touch   = 0x03;
static constexpr int OVR_Controller_Active  = 0x00;

static bool ovr_get_button(int button_mask) {
    if (!s_m_ovr_get_bool) return false;
    int controller = OVR_Controller_Active;
    void* args[] = { &button_mask, &controller };
    auto* result = il2cpp::invoke(s_m_ovr_get_bool, nullptr, args);
    return result && *(bool*)&result;
}

static Vector2 ovr_get_axis2d(int axis) {
    Vector2 result = {0, 0};
    if (!s_m_ovr_get_axis2d) return result;
    int controller = OVR_Controller_Active;
    void* args[] = { &axis, &controller };
    auto* ret = il2cpp::invoke(s_m_ovr_get_axis2d, nullptr, args);
    if (ret) result = *(Vector2*)&ret;
    return result;
}

// Menu input: both grips = toggle menu, thumbstick = navigate, A = select
static bool s_menu_grips_were_held = false;
static bool s_menu_stick_was_up = false;
static bool s_menu_stick_was_down = false;
static bool s_menu_a_was_pressed = false;
static bool s_menu_stick_was_left = false;
static bool s_menu_stick_was_right = false;

static void process_menu_input() {
    if (!s_ovrinput_class) return;

    // Both grips = toggle menu
    bool left_grip = ovr_get_button(OVR_Button_PrimaryHandTrigger);
    bool right_grip = ovr_get_button(OVR_Button_SecondaryHandTrigger);
    bool both_grips = left_grip && right_grip;

    if (both_grips && !s_menu_grips_were_held) {
        g_menu.menu_visible = !g_menu.menu_visible.load();
        LOGI("Menu %s", g_menu.menu_visible.load() ? "OPENED" : "CLOSED");
    }
    s_menu_grips_were_held = both_grips;

    if (!g_menu.menu_visible) return;

    // Right thumbstick up/down = navigate
    Vector2 right_stick = ovr_get_axis2d(OVR_Axis2D_SecondaryThumbstick);

    if (right_stick.y > 0.5f && !s_menu_stick_was_up) {
        int sel = g_menu.menu_selection.load();
        g_menu.menu_selection = (sel - 1 + MENU_ITEM_COUNT) % MENU_ITEM_COUNT;
    }
    s_menu_stick_was_up = right_stick.y > 0.5f;

    if (right_stick.y < -0.5f && !s_menu_stick_was_down) {
        int sel = g_menu.menu_selection.load();
        g_menu.menu_selection = (sel + 1) % MENU_ITEM_COUNT;
    }
    s_menu_stick_was_down = right_stick.y < -0.5f;

    // A button = toggle selected item
    bool a_pressed = ovr_get_button(OVR_Button_One);
    if (a_pressed && !s_menu_a_was_pressed) {
        int sel = g_menu.menu_selection.load();
        auto& item = g_menu_items[sel];
        if (item.type == MenuItem::TOGGLE && item.bool_ptr) {
            *item.bool_ptr = !item.bool_ptr->load();
            LOGI("Toggle %s = %s", item.label, item.bool_ptr->load() ? "ON" : "OFF");
        }
    }
    s_menu_a_was_pressed = a_pressed;

    // Right stick left/right = adjust slider
    if (right_stick.x > 0.5f && !s_menu_stick_was_right) {
        int sel = g_menu.menu_selection.load();
        auto& item = g_menu_items[sel];
        if (item.type == MenuItem::SLIDER && item.float_ptr) {
            float v = item.float_ptr->load() + item.slider_step;
            if (v > item.slider_max) v = item.slider_max;
            *item.float_ptr = v;
            LOGI("Slider %s = %.1f", item.label, v);
        }
    }
    s_menu_stick_was_right = right_stick.x > 0.5f;

    if (right_stick.x < -0.5f && !s_menu_stick_was_left) {
        int sel = g_menu.menu_selection.load();
        auto& item = g_menu_items[sel];
        if (item.type == MenuItem::SLIDER && item.float_ptr) {
            float v = item.float_ptr->load() - item.slider_step;
            if (v < item.slider_min) v = item.slider_min;
            *item.float_ptr = v;
            LOGI("Slider %s = %.1f", item.label, v);
        }
    }
    s_menu_stick_was_left = right_stick.x < -0.5f;
}

// Fly: Trigger+Grip on EITHER hand activates fly.
// Right stick = horizontal movement (relative to head yaw only, NOT pitch)
// Left stick Y = pure vertical up/down (world-space Y axis, not head-relative)
// This avoids the "wacky" effect where looking up/down changes altitude unpredictably.
static void process_fly(void* player) {
    if (!g_menu.fly_enabled || !player) return;

    resolve_fly_methods();

    // Check trigger+grip combo on either hand
    bool left_trigger  = ovr_get_button(OVR_Button_PrimaryIndexTrigger);
    bool left_grip     = ovr_get_button(OVR_Button_PrimaryHandTrigger);
    bool right_trigger = ovr_get_button(OVR_Button_SecondaryIndexTrigger);
    bool right_grip    = ovr_get_button(OVR_Button_SecondaryHandTrigger);

    bool fly_active = (left_trigger && left_grip) || (right_trigger && right_grip);
    g_menu.fly_active = fly_active;

    if (!fly_active) return;

    // Get the player's rigidbody from bodyCollider field
    if (!s_player_class) s_player_class = il2cpp::find_class("GorillaLocomotion.Player");
    if (!s_player_class) return;

    if (!s_f_body_collider)
        s_f_body_collider = il2cpp::class_get_field_from_name(s_player_class, "bodyCollider");
    if (!s_f_body_collider) return;

    void* body_collider = nullptr;
    il2cpp::field_get_value((Il2CppObject*)player, s_f_body_collider, &body_collider);
    if (!body_collider) return;

    // Get Rigidbody from the collider's attachedRigidbody
    auto* collider_class = il2cpp::find_class("UnityEngine.Collider");
    if (!collider_class) return;
    auto* m_get_rb = il2cpp::find_method(collider_class, "get_attachedRigidbody", 0);
    if (!m_get_rb) return;

    auto* rigidbody = il2cpp::invoke(m_get_rb, body_collider);
    if (!rigidbody) return;

    // Disable gravity while flying
    if (s_m_set_use_gravity) {
        bool no_grav = false;
        void* args[] = { &no_grav };
        il2cpp::invoke(s_m_set_use_gravity, rigidbody, args);
    }

    // Get camera transform for head direction (yaw only)
    void* cam_transform = nullptr;
    if (s_m_camera_main && s_m_camera_get_transform) {
        auto* cam = il2cpp::invoke(s_m_camera_main, nullptr);
        if (cam) {
            cam_transform = il2cpp::invoke(s_m_camera_get_transform, cam);
        }
    }

    // Get head forward and right vectors
    Vector3 head_forward = {0, 0, 1};
    Vector3 head_right   = {1, 0, 0};
    if (cam_transform && s_m_get_forward && s_m_get_right) {
        auto* fwd_obj = il2cpp::invoke(s_m_get_forward, cam_transform);
        if (fwd_obj) head_forward = *(Vector3*)&fwd_obj;

        auto* rgt_obj = il2cpp::invoke(s_m_get_right, cam_transform);
        if (rgt_obj) head_right = *(Vector3*)&rgt_obj;
    }

    // Flatten forward/right to XZ plane (remove pitch from movement direction)
    // This is what makes up/down NOT wacky — horizontal movement ignores head tilt
    float fwd_len = sqrtf(head_forward.x * head_forward.x + head_forward.z * head_forward.z);
    if (fwd_len > 0.001f) {
        head_forward.x /= fwd_len;
        head_forward.z /= fwd_len;
    }
    head_forward.y = 0.0f;

    float rgt_len = sqrtf(head_right.x * head_right.x + head_right.z * head_right.z);
    if (rgt_len > 0.001f) {
        head_right.x /= rgt_len;
        head_right.z /= rgt_len;
    }
    head_right.y = 0.0f;

    // Read thumbstick input
    // Left stick Y = vertical (world up/down)
    // Right stick = horizontal (forward/back + strafe)
    Vector2 left_stick  = ovr_get_axis2d(OVR_Axis2D_PrimaryThumbstick);
    Vector2 right_stick = ovr_get_axis2d(OVR_Axis2D_SecondaryThumbstick);

    float speed = g_menu.fly_speed.load();

    // Build velocity: horizontal from right stick, vertical from left stick Y
    Vector3 velocity = {0, 0, 0};

    // Forward/back (right stick Y) — relative to flattened head direction
    velocity.x += head_forward.x * right_stick.y * speed;
    velocity.z += head_forward.z * right_stick.y * speed;

    // Strafe (right stick X) — relative to flattened head right
    velocity.x += head_right.x * right_stick.x * speed;
    velocity.z += head_right.z * right_stick.x * speed;

    // Vertical (left stick Y) — pure world-space up/down, smooth and predictable
    velocity.y = left_stick.y * speed;

    // Apply velocity to rigidbody
    if (s_m_set_velocity) {
        void* args[] = { &velocity };
        il2cpp::invoke(s_m_set_velocity, rigidbody, args);
    }
}

// Re-enable gravity when fly stops
static bool s_was_flying = false;

static void restore_gravity(void* player) {
    if (!s_was_flying || g_menu.fly_active) return;

    if (!s_player_class || !s_f_body_collider) return;
    void* body_collider = nullptr;
    il2cpp::field_get_value((Il2CppObject*)player, s_f_body_collider, &body_collider);
    if (!body_collider) return;

    auto* collider_class = il2cpp::find_class("UnityEngine.Collider");
    auto* m_get_rb = il2cpp::find_method(collider_class, "get_attachedRigidbody", 0);
    if (!m_get_rb) return;

    auto* rigidbody = il2cpp::invoke(m_get_rb, body_collider);
    if (!rigidbody || !s_m_set_use_gravity) return;

    bool yes_grav = true;
    void* args[] = { &yes_grav };
    il2cpp::invoke(s_m_set_use_gravity, rigidbody, args);
    LOGI("Gravity restored");
}

static void* (*orig_player_update)(void* self) = nullptr;
static void hook_player_update(void* self) {
    orig_player_update(self);
    if (!self) return;

    // Process menu input every frame
    process_menu_input();

    // Process fly
    process_fly(self);

    // Restore gravity when fly deactivates
    if (s_was_flying && !g_menu.fly_active)
        restore_gravity(self);
    s_was_flying = g_menu.fly_active.load();

    // Speed boost
    if (g_menu.speed_boost_enabled) {
        if (!s_player_class) s_player_class = il2cpp::find_class("GorillaLocomotion.Player");
        if (!s_f_max_jump && s_player_class)
            s_f_max_jump = il2cpp::class_get_field_from_name(s_player_class, "maxJumpSpeed");
        if (s_f_max_jump) {
            float val = g_menu.speed_max_jump.load();
            il2cpp::field_set_value((Il2CppObject*)self, s_f_max_jump, &val);
        }
    }
}

void hooks::install_movement() {
    resolve_fly_methods();
    hook_method("GorillaLocomotion.Player", "Update", 0,
                (void*)hook_player_update, (void**)&orig_player_update);
    LOGI("Movement hooks installed (fly + speed boost)");
}


// ============================================================================
// COMBAT
// ============================================================================
static void* (*orig_pick_monsters)(void* self, void* arg1, int monster_count) = nullptr;
static void* hook_pick_monsters(void* self, void* arg1, int monster_count) {
    auto* result = orig_pick_monsters(self, arg1, monster_count);
    if (!g_menu.always_monster_enabled || monster_count <= 0 || !result)
        return result;

    auto* ape_class = il2cpp::find_class("NetworkApe");
    auto* m_get_local = il2cpp::find_method(ape_class, "get_Local", 0);
    if (!m_get_local) return result;
    auto* local_ape = il2cpp::invoke(m_get_local, nullptr);
    if (!local_ape) return result;
    auto* m_get_owner = il2cpp::find_method(ape_class, "get_Owner", 0);
    if (!m_get_owner) return result;
    auto* player_ref = il2cpp::invoke(m_get_owner, local_ape);
    if (!player_ref) return result;

    auto* m_add = il2cpp::find_method((Il2CppClass*)result, "Add", 1);
    if (m_add) {
        void* params[] = { player_ref };
        il2cpp::invoke(m_add, result, params);
        LOGI("Injected local player into monster list");
    }
    return result;
}

static void* (*orig_sandbox_lets)(void* self, void* arg) = nullptr;
static void* hook_sandbox_lets(void* self, void* arg) {
    auto* result = orig_sandbox_lets(self, arg);
    if (g_menu.monster_kills_enabled) return (void*)(uintptr_t)1;
    return result;
}

static void* (*orig_harms)(void* self, void* arg) = nullptr;
static void* hook_harms(void* self, void* arg) {
    auto* result = orig_harms(self, arg);
    if (g_menu.monster_kills_enabled) return (void*)(uintptr_t)1;
    return result;
}

static void* (*orig_no_punches)(void* self) = nullptr;
static void* hook_no_punches(void* self) {
    if (g_menu.monster_kills_enabled) return (void*)(uintptr_t)0;
    return orig_no_punches(self);
}

static void* (*orig_says_no_punches)(void* self) = nullptr;
static void* hook_says_no_punches(void* self) {
    if (g_menu.monster_kills_enabled) return (void*)(uintptr_t)0;
    return orig_says_no_punches(self);
}

static void* (*orig_can_touch)(void* self, void* arg) = nullptr;
static void* hook_can_touch(void* self, void* arg) {
    if (g_menu.monster_kills_enabled) return (void*)(uintptr_t)1;
    return orig_can_touch(self, arg);
}

void hooks::install_combat() {
    hook_method("GillaModeRound", "PickMonsters", 2,
                (void*)hook_pick_monsters, (void**)&orig_pick_monsters);
    hook_method("MonsterPlayer", "SandboxLets", 1,
                (void*)hook_sandbox_lets, (void**)&orig_sandbox_lets);
    hook_method("NetworkApe", "Harms", 1,
                (void*)hook_harms, (void**)&orig_harms);
    hook_method("NetworkApe", "NoPunchesFrom", 0,
                (void*)hook_no_punches, (void**)&orig_no_punches);
    hook_method("NetworkApe", "get_SaysNoToPunches", 0,
                (void*)hook_says_no_punches, (void**)&orig_says_no_punches);
    hook_method("MonsterPlayer", "CanTouch", 1,
                (void*)hook_can_touch, (void**)&orig_can_touch);
    LOGI("Combat hooks installed");
}


// ============================================================================
// MISC — VIP spoof
// ============================================================================
void hooks::install_misc() {
    hook_method("GillaServerPanel", "get_YouAreVip", 0, (void*)hook_return_true);
    hook_method("NameTitles", "get_OwnsVip", 0, (void*)hook_return_true);
    LOGI("Misc hooks installed (VIP)");
}


// ============================================================================
// INSTALL ALL
// ============================================================================
void hooks::install_all() {
    LOGI("=== Installing Gilla Mod hooks ===");
    install_anti_detection();
    install_host_fix();
    install_movement();
    install_combat();
    install_misc();
    LOGI("=== All hooks installed ===");
    LOGI("Controls: Both Grips = Menu | Trigger+Grip = Fly");
    LOGI("Menu: Right Stick Up/Down = Navigate | A = Toggle | Right Stick Left/Right = Adjust");
    LOGI("Fly: Right Stick = Move Horizontal | Left Stick Up/Down = Altitude");
}
