#include "il2cpp.h"
#include <unordered_map>
#include <string>
#include <mutex>

#define RESOLVE(name) \
    il2cpp::name = (il2cpp_##name##_t)dlsym(il2cpp::il2cpp_handle, "il2cpp_" #name); \
    if (!il2cpp::name) LOGE("Failed to resolve il2cpp_" #name);

static std::unordered_map<std::string, Il2CppClass*> s_class_cache;
static std::mutex s_cache_mutex;

bool il2cpp::init() {
    il2cpp_handle = dlopen("libil2cpp.so", RTLD_LAZY);
    if (!il2cpp_handle) {
        LOGE("Failed to dlopen libil2cpp.so: %s", dlerror());
        return false;
    }

    // Get base address for RVA calculations
    Dl_info info;
    if (dladdr(dlsym(il2cpp_handle, "il2cpp_init"), &info)) {
        il2cpp_base = (uintptr_t)info.dli_fbase;
        LOGI("libil2cpp.so base: 0x%lx", il2cpp_base);
    }

    RESOLVE(domain_get);
    RESOLVE(domain_get_assemblies);
    RESOLVE(thread_attach);
    RESOLVE(assembly_get_image);
    RESOLVE(class_from_name);
    RESOLVE(image_get_class);
    RESOLVE(image_get_class_count);
    RESOLVE(class_get_method_from_name);
    RESOLVE(class_get_methods);
    RESOLVE(class_get_field_from_name);
    RESOLVE(method_get_name);
    RESOLVE(method_get_param_count);
    RESOLVE(runtime_invoke);
    RESOLVE(object_new);
    RESOLVE(string_new);
    RESOLVE(string_new_utf16);
    RESOLVE(field_get_value);
    RESOLVE(field_set_value);
    RESOLVE(field_static_get_value);
    RESOLVE(field_static_set_value);
    RESOLVE(class_get_type);
    RESOLVE(class_get_nested_types);
    RESOLVE(class_get_name);
    RESOLVE(class_get_namespace);
    RESOLVE(array_new);

    if (!domain_get || !class_get_method_from_name || !runtime_invoke) {
        LOGE("Critical Il2Cpp APIs missing");
        return false;
    }

    LOGI("Il2Cpp API resolved successfully");
    return true;
}

Il2CppImage* il2cpp::get_assembly_image(const char* assembly_name) {
    auto* domain = domain_get();
    if (!domain) return nullptr;
    size_t count = 0;
    auto** assemblies = domain_get_assemblies(domain, &count);
    for (size_t i = 0; i < count; i++) {
        auto* image = assembly_get_image(assemblies[i]);
        if (!image) continue;
        // The image "name" is accessible via il2cpp internals;
        // we iterate classes to match by checking assembly name heuristically.
        // For now, store a known mapping.
        // TODO: use il2cpp_image_get_name if exported
    }
    return nullptr; // Fallback; use find_class instead
}

Il2CppClass* il2cpp::find_class(const char* class_name) {
    {
        std::lock_guard<std::mutex> lock(s_cache_mutex);
        auto it = s_class_cache.find(class_name);
        if (it != s_class_cache.end()) return it->second;
    }

    auto* domain = domain_get();
    if (!domain) return nullptr;
    size_t asm_count = 0;
    auto** assemblies = domain_get_assemblies(domain, &asm_count);

    // Split "Namespace.ClassName" into namespace + name
    std::string full(class_name);
    std::string ns, name;
    auto dot = full.rfind('.');
    if (dot != std::string::npos) {
        ns = full.substr(0, dot);
        name = full.substr(dot + 1);
    } else {
        name = full;
    }

    for (size_t i = 0; i < asm_count; i++) {
        auto* image = assembly_get_image(assemblies[i]);
        if (!image) continue;

        // Try direct lookup first
        auto* klass = class_from_name(image, ns.c_str(), name.c_str());
        if (klass) {
            std::lock_guard<std::mutex> lock(s_cache_mutex);
            s_class_cache[class_name] = klass;
            return klass;
        }

        // If that failed and we have no namespace, scan all classes
        if (ns.empty()) {
            size_t cls_count = image_get_class_count(image);
            for (size_t j = 0; j < cls_count; j++) {
                auto* c = image_get_class(image, j);
                if (!c) continue;
                const char* cname = class_get_name(c);
                if (cname && strcmp(cname, name.c_str()) == 0) {
                    std::lock_guard<std::mutex> lock(s_cache_mutex);
                    s_class_cache[class_name] = c;
                    return c;
                }
            }
        }
    }

    LOGE("Class not found: %s", class_name);
    return nullptr;
}

Il2CppClass* il2cpp::find_class(Il2CppImage* image, const char* ns, const char* name) {
    return class_from_name(image, ns, name);
}

const Il2CppMethodInfo* il2cpp::find_method(Il2CppClass* klass, const char* name, int param_count) {
    if (!klass) return nullptr;
    return class_get_method_from_name(klass, name, param_count);
}

void* il2cpp::get_method_ptr(Il2CppClass* klass, const char* name, int param_count) {
    auto* method = find_method(klass, name, param_count);
    if (!method) {
        LOGE("Method not found: %s/%d", name, param_count);
        return nullptr;
    }
    // The MethodInfo struct stores the method pointer at offset 0 (methodPointer field)
    return *(void**)method;
}

Il2CppObject* il2cpp::invoke(const Il2CppMethodInfo* method, void* obj, void** params) {
    Il2CppObject* exc = nullptr;
    auto* result = runtime_invoke(method, obj, params, &exc);
    if (exc) {
        LOGE("Il2Cpp invoke exception");
    }
    return result;
}

Il2CppObject* il2cpp::invoke(const Il2CppMethodInfo* method, void* obj) {
    return invoke(method, obj, nullptr);
}
