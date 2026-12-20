#pragma once
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <android/log.h>

#define LOG_TAG "GillaMod"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// --- Il2Cpp opaque types ---
typedef void  Il2CppDomain;
typedef void  Il2CppAssembly;
typedef void  Il2CppImage;
typedef void  Il2CppClass;
typedef void  Il2CppMethodInfo;
typedef void  Il2CppFieldInfo;
typedef void  Il2CppType;
typedef void  Il2CppThread;

struct Il2CppObject {
    void* klass;  // Il2CppClass*
    void* monitor;
};

typedef void Il2CppArray;

struct Il2CppString {
    Il2CppObject object;
    int32_t length;
    uint16_t chars[1]; // variable length UTF-16
};

// --- Il2Cpp API function pointer types ---
typedef Il2CppDomain*    (*il2cpp_domain_get_t)();
typedef Il2CppAssembly** (*il2cpp_domain_get_assemblies_t)(Il2CppDomain*, size_t*);
typedef Il2CppThread*    (*il2cpp_thread_attach_t)(Il2CppDomain*);
typedef Il2CppImage*     (*il2cpp_assembly_get_image_t)(const Il2CppAssembly*);
typedef Il2CppClass*     (*il2cpp_class_from_name_t)(const Il2CppImage*, const char* ns, const char* name);
typedef Il2CppClass*     (*il2cpp_image_get_class_t)(const Il2CppImage*, size_t idx);
typedef size_t           (*il2cpp_image_get_class_count_t)(const Il2CppImage*);
typedef const Il2CppMethodInfo* (*il2cpp_class_get_method_from_name_t)(Il2CppClass*, const char*, int argCount);
typedef const Il2CppMethodInfo* (*il2cpp_class_get_methods_t)(Il2CppClass*, void** iter);
typedef Il2CppFieldInfo* (*il2cpp_class_get_field_from_name_t)(Il2CppClass*, const char*);
typedef const char*      (*il2cpp_method_get_name_t)(const Il2CppMethodInfo*);
typedef int              (*il2cpp_method_get_param_count_t)(const Il2CppMethodInfo*);
typedef void*            (*il2cpp_method_get_pointer_t)(const Il2CppMethodInfo*);  // internal, not always exported
typedef Il2CppObject*    (*il2cpp_runtime_invoke_t)(const Il2CppMethodInfo*, void* obj, void** params, Il2CppObject** exc);
typedef Il2CppObject*    (*il2cpp_object_new_t)(Il2CppClass*);
typedef Il2CppString*    (*il2cpp_string_new_t)(const char*);
typedef Il2CppString*    (*il2cpp_string_new_utf16_t)(const uint16_t*, int32_t len);
typedef void             (*il2cpp_field_get_value_t)(Il2CppObject*, Il2CppFieldInfo*, void* out);
typedef void             (*il2cpp_field_set_value_t)(Il2CppObject*, Il2CppFieldInfo*, void* value);
typedef void             (*il2cpp_field_static_get_value_t)(Il2CppFieldInfo*, void* out);
typedef void             (*il2cpp_field_static_set_value_t)(Il2CppFieldInfo*, void* value);
typedef Il2CppClass*     (*il2cpp_field_get_type_class_t)(Il2CppFieldInfo*);
typedef const Il2CppType*(*il2cpp_class_get_type_t)(Il2CppClass*);
typedef Il2CppClass*     (*il2cpp_class_get_nested_types_t)(Il2CppClass*, void** iter);
typedef const char*      (*il2cpp_class_get_name_t)(Il2CppClass*);
typedef const char*      (*il2cpp_class_get_namespace_t)(Il2CppClass*);
typedef Il2CppArray*     (*il2cpp_array_new_t)(Il2CppClass*, size_t len);

// --- Global API pointers ---
namespace il2cpp {
    inline il2cpp_domain_get_t                  domain_get;
    inline il2cpp_domain_get_assemblies_t       domain_get_assemblies;
    inline il2cpp_thread_attach_t               thread_attach;
    inline il2cpp_assembly_get_image_t          assembly_get_image;
    inline il2cpp_class_from_name_t             class_from_name;
    inline il2cpp_image_get_class_t             image_get_class;
    inline il2cpp_image_get_class_count_t       image_get_class_count;
    inline il2cpp_class_get_method_from_name_t  class_get_method_from_name;
    inline il2cpp_class_get_methods_t           class_get_methods;
    inline il2cpp_class_get_field_from_name_t   class_get_field_from_name;
    inline il2cpp_method_get_name_t             method_get_name;
    inline il2cpp_method_get_param_count_t      method_get_param_count;
    inline il2cpp_runtime_invoke_t              runtime_invoke;
    inline il2cpp_object_new_t                  object_new;
    inline il2cpp_string_new_t                  string_new;
    inline il2cpp_string_new_utf16_t            string_new_utf16;
    inline il2cpp_field_get_value_t             field_get_value;
    inline il2cpp_field_set_value_t             field_set_value;
    inline il2cpp_field_static_get_value_t      field_static_get_value;
    inline il2cpp_field_static_set_value_t      field_static_set_value;
    inline il2cpp_class_get_type_t              class_get_type;
    inline il2cpp_class_get_nested_types_t      class_get_nested_types;
    inline il2cpp_class_get_name_t              class_get_name;
    inline il2cpp_class_get_namespace_t         class_get_namespace;
    inline il2cpp_array_new_t                   array_new;

    inline uintptr_t il2cpp_base = 0;
    inline void*     il2cpp_handle = nullptr;

    bool init();

    // Helpers
    Il2CppImage*  get_assembly_image(const char* assembly_name);
    Il2CppClass*  find_class(const char* class_name);
    Il2CppClass*  find_class(Il2CppImage* image, const char* ns, const char* name);
    const Il2CppMethodInfo* find_method(Il2CppClass* klass, const char* name, int param_count);
    void*         get_method_ptr(Il2CppClass* klass, const char* name, int param_count);
    Il2CppObject* invoke(const Il2CppMethodInfo* method, void* obj, void** params);
    Il2CppObject* invoke(const Il2CppMethodInfo* method, void* obj);
}
