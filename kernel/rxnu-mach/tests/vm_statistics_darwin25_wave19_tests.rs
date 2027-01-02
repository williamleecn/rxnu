#![forbid(unsafe_code)]

use rxnu_mach::vm::*;

#[test]
fn darwin25_vm_flags_and_composite_masks_match_xnu() {
    assert_eq!(VM_FLAGS_FIXED, 0x0000_0000);
    assert_eq!(VM_FLAGS_ANYWHERE, 0x0000_0001);
    assert_eq!(VM_FLAGS_PURGABLE, 0x0000_0002);
    assert_eq!(VM_FLAGS_4GB_CHUNK, 0x0000_0004);
    assert_eq!(VM_FLAGS_RANDOM_ADDR, 0x0000_0008);
    assert_eq!(VM_FLAGS_NO_CACHE, 0x0000_0010);
    assert_eq!(VM_FLAGS_RESILIENT_CODESIGN, 0x0000_0020);
    assert_eq!(VM_FLAGS_RESILIENT_MEDIA, 0x0000_0040);
    assert_eq!(VM_FLAGS_PERMANENT, 0x0000_0080);
    assert_eq!(VM_FLAGS_TPRO, 0x0000_1000);
    assert_eq!(VM_FLAGS_MTE, 0x0000_2000);
    assert_eq!(VM_FLAGS_OVERWRITE, 0x0000_4000);
    assert_eq!(VM_FLAGS_SUPERPAGE_MASK, 0x0007_0000);
    assert_eq!(VM_FLAGS_RETURN_DATA_ADDR, 0x0010_0000);
    assert_eq!(VM_FLAGS_GUARD_OBJECT_OPTOUT, 0x0040_0000);
    assert_eq!(VM_FLAGS_RETURN_4K_DATA_ADDR, 0x0080_0000);
    assert_eq!(VM_FLAGS_ALIAS_MASK, 0xFF00_0000);

    assert_eq!(VM_FLAGS_HW, VM_FLAGS_TPRO | VM_FLAGS_MTE);
    assert_eq!(VM_FLAGS_ANY_MASK, 0xFFD7_70FF);
    assert_eq!(VM_FLAGS_USER_ALLOCATE, 0xFF47_709F);
    assert_eq!(
        VM_FLAGS_USER_MAP,
        VM_FLAGS_USER_ALLOCATE | VM_FLAGS_RETURN_4K_DATA_ADDR | VM_FLAGS_RETURN_DATA_ADDR
    );
    assert_eq!(
        VM_FLAGS_USER_REMAP,
        VM_FLAGS_FIXED
            | VM_FLAGS_ANYWHERE
            | VM_FLAGS_RANDOM_ADDR
            | VM_FLAGS_OVERWRITE
            | VM_FLAGS_RETURN_DATA_ADDR
            | VM_FLAGS_RESILIENT_CODESIGN
            | VM_FLAGS_RESILIENT_MEDIA
    );

    assert_eq!(VM_REALLOCATE_DEALLOCATE_SOURCE, 0x0);
    assert_eq!(VM_REALLOCATE_ZERO_FILL_SOURCE, 0x1);
}

#[test]
fn darwin25_superpage_flags_match_xnu() {
    assert_eq!(VM_FLAGS_SUPERPAGE_SHIFT, 16);
    assert_eq!(SUPERPAGE_NONE, 0);
    assert_eq!(SUPERPAGE_SIZE_ANY, 1);
    assert_eq!(SUPERPAGE_SIZE_2MB, 2);
    assert_eq!(VM_FLAGS_SUPERPAGE_NONE, 0x0000_0000);
    assert_eq!(VM_FLAGS_SUPERPAGE_SIZE_ANY, 0x0001_0000);
    assert_eq!(VM_FLAGS_SUPERPAGE_SIZE_2MB, 0x0002_0000);
    assert_eq!(VM_FLAGS_SUPERPAGE_SIZE_2MB & VM_FLAGS_SUPERPAGE_MASK, VM_FLAGS_SUPERPAGE_SIZE_2MB);
    assert_eq!(VM_FLAGS_SUPERPAGE_SIZE_ANY & VM_FLAGS_SUPERPAGE_MASK, VM_FLAGS_SUPERPAGE_SIZE_ANY);
}

#[test]
fn darwin25_vm_page_query_bits_are_distinct_and_match_xnu() {
    let bits = [
        (VM_PAGE_QUERY_PAGE_PRESENT, 0x001),
        (VM_PAGE_QUERY_PAGE_FICTITIOUS, 0x002),
        (VM_PAGE_QUERY_PAGE_REF, 0x004),
        (VM_PAGE_QUERY_PAGE_DIRTY, 0x008),
        (VM_PAGE_QUERY_PAGE_PAGED_OUT, 0x010),
        (VM_PAGE_QUERY_PAGE_COPIED, 0x020),
        (VM_PAGE_QUERY_PAGE_SPECULATIVE, 0x040),
        (VM_PAGE_QUERY_PAGE_EXTERNAL, 0x080),
        (VM_PAGE_QUERY_PAGE_CS_VALIDATED, 0x100),
        (VM_PAGE_QUERY_PAGE_CS_TAINTED, 0x200),
        (VM_PAGE_QUERY_PAGE_CS_NX, 0x400),
        (VM_PAGE_QUERY_PAGE_REUSABLE, 0x800),
    ];
    let mut union = 0i32;
    for (idx, (actual, expected)) in bits.iter().enumerate() {
        assert_eq!(*actual, *expected);
        assert_eq!(*actual, 1i32 << idx);
        assert_eq!(union & *actual, 0);
        union |= *actual;
    }
    assert_eq!(union, 0x0FFF);
}

#[test]
fn darwin25_vm_memory_tags_complete_and_match_xnu() {
    assert_eq!(VM_MEMORY_COUNT, 256);

    let expected: &[(u8, u8, &str)] = &[
        (VM_MEMORY_MALLOC, 1, "MALLOC"),
        (VM_MEMORY_MALLOC_SMALL, 2, "MALLOC_SMALL"),
        (VM_MEMORY_MALLOC_LARGE, 3, "MALLOC_LARGE"),
        (VM_MEMORY_MALLOC_HUGE, 4, "MALLOC_HUGE"),
        (VM_MEMORY_SBRK, 5, "SBRK"),
        (VM_MEMORY_REALLOC, 6, "REALLOC"),
        (VM_MEMORY_MALLOC_TINY, 7, "MALLOC_TINY"),
        (VM_MEMORY_MALLOC_LARGE_REUSABLE, 8, "MALLOC_LARGE_REUSABLE"),
        (VM_MEMORY_MALLOC_LARGE_REUSED, 9, "MALLOC_LARGE_REUSED"),
        (VM_MEMORY_ANALYSIS_TOOL, 10, "ANALYSIS_TOOL"),
        (VM_MEMORY_MALLOC_NANO, 11, "MALLOC_NANO"),
        (VM_MEMORY_MALLOC_MEDIUM, 12, "MALLOC_MEDIUM"),
        (VM_MEMORY_MALLOC_PROB_GUARD, 13, "MALLOC_PROB_GUARD"),
        (VM_MEMORY_MACH_MSG, 20, "MACH_MSG"),
        (VM_MEMORY_IOKIT, 21, "IOKIT"),
        (VM_MEMORY_VM_RECLAIM, 22, "VM_RECLAIM"),
        (VM_MEMORY_STACK, 30, "STACK"),
        (VM_MEMORY_GUARD, 31, "GUARD"),
        (VM_MEMORY_SHARED_PMAP, 32, "SHARED_PMAP"),
        (VM_MEMORY_DYLIB, 33, "DYLIB"),
        (VM_MEMORY_OBJC_DISPATCHERS, 34, "OBJC_DISPATCHERS"),
        (VM_MEMORY_UNSHARED_PMAP, 35, "UNSHARED_PMAP"),
        (VM_MEMORY_LIBCHANNEL, 36, "LIBCHANNEL"),
        (VM_MEMORY_APPKIT, 40, "APPKIT"),
        (VM_MEMORY_FOUNDATION, 41, "FOUNDATION"),
        (VM_MEMORY_COREGRAPHICS, 42, "COREGRAPHICS"),
        (VM_MEMORY_CORESERVICES, 43, "CORESERVICES"),
        (VM_MEMORY_JAVA, 44, "JAVA"),
        (VM_MEMORY_COREDATA, 45, "COREDATA"),
        (VM_MEMORY_COREDATA_OBJECTIDS, 46, "COREDATA_OBJECTIDS"),
        (VM_MEMORY_ATS, 50, "ATS"),
        (VM_MEMORY_LAYERKIT, 51, "LAYERKIT"),
        (VM_MEMORY_CGIMAGE, 52, "CGIMAGE"),
        (VM_MEMORY_TCMALLOC, 53, "TCMALLOC"),
        (VM_MEMORY_COREGRAPHICS_DATA, 54, "COREGRAPHICS_DATA"),
        (VM_MEMORY_COREGRAPHICS_SHARED, 55, "COREGRAPHICS_SHARED"),
        (VM_MEMORY_COREGRAPHICS_FRAMEBUFFERS, 56, "COREGRAPHICS_FRAMEBUFFERS"),
        (VM_MEMORY_COREGRAPHICS_BACKINGSTORES, 57, "COREGRAPHICS_BACKINGSTORES"),
        (VM_MEMORY_COREGRAPHICS_XALLOC, 58, "COREGRAPHICS_XALLOC"),
        (VM_MEMORY_DYLD, 60, "DYLD"),
        (VM_MEMORY_DYLD_MALLOC, 61, "DYLD_MALLOC"),
        (VM_MEMORY_SQLITE, 62, "SQLITE"),
        (VM_MEMORY_JAVASCRIPT_CORE, 63, "JAVASCRIPT_CORE"),
        (
            VM_MEMORY_JAVASCRIPT_JIT_EXECUTABLE_ALLOCATOR,
            64,
            "JAVASCRIPT_JIT_EXECUTABLE_ALLOCATOR",
        ),
        (VM_MEMORY_JAVASCRIPT_JIT_REGISTER_FILE, 65, "JAVASCRIPT_JIT_REGISTER_FILE"),
        (VM_MEMORY_GLSL, 66, "GLSL"),
        (VM_MEMORY_OPENCL, 67, "OPENCL"),
        (VM_MEMORY_COREIMAGE, 68, "COREIMAGE"),
        (VM_MEMORY_WEBCORE_PURGEABLE_BUFFERS, 69, "WEBCORE_PURGEABLE_BUFFERS"),
        (VM_MEMORY_IMAGEIO, 70, "IMAGEIO"),
        (VM_MEMORY_COREPROFILE, 71, "COREPROFILE"),
        (VM_MEMORY_ASSETSD, 72, "ASSETSD"),
        (VM_MEMORY_OS_ALLOC_ONCE, 73, "OS_ALLOC_ONCE"),
        (VM_MEMORY_LIBDISPATCH, 74, "LIBDISPATCH"),
        (VM_MEMORY_ACCELERATE, 75, "ACCELERATE"),
        (VM_MEMORY_COREUI, 76, "COREUI"),
        (VM_MEMORY_COREUIFILE, 77, "COREUIFILE"),
        (VM_MEMORY_GENEALOGY, 78, "GENEALOGY"),
        (VM_MEMORY_RAWCAMERA, 79, "RAWCAMERA"),
        (VM_MEMORY_CORPSEINFO, 80, "CORPSEINFO"),
        (VM_MEMORY_ASL, 81, "ASL"),
        (VM_MEMORY_SWIFT_RUNTIME, 82, "SWIFT_RUNTIME"),
        (VM_MEMORY_SWIFT_METADATA, 83, "SWIFT_METADATA"),
        (VM_MEMORY_DHMM, 84, "DHMM"),
        (VM_MEMORY_DFR, 85, "DFR"),
        (VM_MEMORY_SCENEKIT, 86, "SCENEKIT"),
        (VM_MEMORY_SKYWALK, 87, "SKYWALK"),
        (VM_MEMORY_IOSURFACE, 88, "IOSURFACE"),
        (VM_MEMORY_LIBNETWORK, 89, "LIBNETWORK"),
        (VM_MEMORY_AUDIO, 90, "AUDIO"),
        (VM_MEMORY_VIDEOBITSTREAM, 91, "VIDEOBITSTREAM"),
        (VM_MEMORY_CM_XPC, 92, "CM_XPC"),
        (VM_MEMORY_CM_RPC, 93, "CM_RPC"),
        (VM_MEMORY_CM_MEMORYPOOL, 94, "CM_MEMORYPOOL"),
        (VM_MEMORY_CM_READCACHE, 95, "CM_READCACHE"),
        (VM_MEMORY_CM_CRABS, 96, "CM_CRABS"),
        (VM_MEMORY_QUICKLOOK_THUMBNAILS, 97, "QUICKLOOK_THUMBNAILS"),
        (VM_MEMORY_ACCOUNTS, 98, "ACCOUNTS"),
        (VM_MEMORY_SANITIZER, 99, "SANITIZER"),
        (VM_MEMORY_IOACCELERATOR, 100, "IOACCELERATOR"),
        (VM_MEMORY_CM_REGWARP, 101, "CM_REGWARP"),
        (VM_MEMORY_EAR_DECODER, 102, "EAR_DECODER"),
        (VM_MEMORY_COREUI_CACHED_IMAGE_DATA, 103, "COREUI_CACHED_IMAGE_DATA"),
        (VM_MEMORY_COLORSYNC, 104, "COLORSYNC"),
        (VM_MEMORY_BTINFO, 105, "BTINFO"),
        (VM_MEMORY_CM_HLS, 106, "CM_HLS"),
        (VM_MEMORY_COMPOSITOR_SERVICES, 107, "COMPOSITOR_SERVICES"),
        (VM_MEMORY_ROSETTA, 230, "ROSETTA"),
        (VM_MEMORY_ROSETTA_THREAD_CONTEXT, 231, "ROSETTA_THREAD_CONTEXT"),
        (VM_MEMORY_ROSETTA_INDIRECT_BRANCH_MAP, 232, "ROSETTA_INDIRECT_BRANCH_MAP"),
        (VM_MEMORY_ROSETTA_RETURN_STACK, 233, "ROSETTA_RETURN_STACK"),
        (VM_MEMORY_ROSETTA_EXECUTABLE_HEAP, 234, "ROSETTA_EXECUTABLE_HEAP"),
        (VM_MEMORY_ROSETTA_USER_LDT, 235, "ROSETTA_USER_LDT"),
        (VM_MEMORY_ROSETTA_ARENA, 236, "ROSETTA_ARENA"),
        (VM_MEMORY_ROSETTA_10, 239, "ROSETTA_10"),
        (VM_MEMORY_APPLICATION_SPECIFIC_1, 240, "APPLICATION_SPECIFIC_1"),
        (VM_MEMORY_APPLICATION_SPECIFIC_2, 241, "APPLICATION_SPECIFIC_2"),
        (VM_MEMORY_APPLICATION_SPECIFIC_3, 242, "APPLICATION_SPECIFIC_3"),
        (VM_MEMORY_APPLICATION_SPECIFIC_4, 243, "APPLICATION_SPECIFIC_4"),
        (VM_MEMORY_APPLICATION_SPECIFIC_5, 244, "APPLICATION_SPECIFIC_5"),
        (VM_MEMORY_APPLICATION_SPECIFIC_6, 245, "APPLICATION_SPECIFIC_6"),
        (VM_MEMORY_APPLICATION_SPECIFIC_7, 246, "APPLICATION_SPECIFIC_7"),
        (VM_MEMORY_APPLICATION_SPECIFIC_8, 247, "APPLICATION_SPECIFIC_8"),
        (VM_MEMORY_APPLICATION_SPECIFIC_9, 248, "APPLICATION_SPECIFIC_9"),
        (VM_MEMORY_APPLICATION_SPECIFIC_10, 249, "APPLICATION_SPECIFIC_10"),
        (VM_MEMORY_APPLICATION_SPECIFIC_11, 250, "APPLICATION_SPECIFIC_11"),
        (VM_MEMORY_APPLICATION_SPECIFIC_12, 251, "APPLICATION_SPECIFIC_12"),
        (VM_MEMORY_APPLICATION_SPECIFIC_13, 252, "APPLICATION_SPECIFIC_13"),
        (VM_MEMORY_APPLICATION_SPECIFIC_14, 253, "APPLICATION_SPECIFIC_14"),
        (VM_MEMORY_APPLICATION_SPECIFIC_15, 254, "APPLICATION_SPECIFIC_15"),
        (VM_MEMORY_APPLICATION_SPECIFIC_16, 255, "APPLICATION_SPECIFIC_16"),
    ];

    for &(actual, num, name) in expected {
        assert_eq!(actual, num);
        assert_eq!(vm_memory_tag_name(actual), name);
    }

    // Aliases match their canonical tags.
    assert_eq!(VM_MEMORY_CARBON, VM_MEMORY_CORESERVICES);
    assert_eq!(VM_MEMORY_COREGRAPHICS_MISC, VM_MEMORY_COREGRAPHICS);
    assert_eq!(VM_MEMORY_WEBASSEMBLY, VM_MEMORY_JAVASCRIPT_CORE);
    assert_eq!(vm_memory_tag_name(VM_MEMORY_CARBON), "CORESERVICES");
    assert_eq!(vm_memory_tag_name(VM_MEMORY_COREGRAPHICS_MISC), "COREGRAPHICS");
    assert_eq!(vm_memory_tag_name(VM_MEMORY_WEBASSEMBLY), "JAVASCRIPT_CORE");
    assert_eq!(vm_memory_tag_name(0), "UNKNOWN");
    assert_eq!(vm_memory_tag_name(229), "UNKNOWN");
}

#[test]
fn vm_make_tag_and_extract_tag_roundtrip_all_256_values() {
    for tag in 0u8..=u8::MAX {
        let encoded = vm_make_tag(tag);
        assert_eq!(encoded as u32 & !VM_FLAGS_ALIAS_MASK, 0);
        assert_eq!(vm_extract_tag(encoded), tag);

        let combined = encoded | (VM_FLAGS_ANYWHERE | VM_FLAGS_PURGABLE | VM_FLAGS_PERMANENT) as i32;
        assert_eq!(vm_extract_tag(combined), tag);
    }
    assert_eq!(vm_make_tag(VM_MEMORY_APPLICATION_SPECIFIC_16), 0xFF00_0000u32 as i32);
    assert_eq!(vm_extract_tag(0xFF00_0000u32 as i32), 255);
}

#[test]
fn task_vm_space_preserves_darwin25_user_tags_across_allocate_and_region_query() {
    let mut vm = TaskVmSpace::new(false);
    let test_tags = [
        VM_MEMORY_MALLOC,
        VM_MEMORY_IOKIT,
        VM_MEMORY_IOSURFACE,
        VM_MEMORY_DYLIB,
        VM_MEMORY_SKYWALK,
        VM_MEMORY_ROSETTA,
        VM_MEMORY_JAVASCRIPT_CORE,
        VM_MEMORY_COREGRAPHICS_BACKINGSTORES,
        VM_MEMORY_IOACCELERATOR,
        VM_MEMORY_APPLICATION_SPECIFIC_1,
        VM_MEMORY_APPLICATION_SPECIFIC_16,
    ];

    for &tag in &test_tags {
        let flags = vm_make_tag(tag) | (VM_FLAGS_ANYWHERE as i32);
        let extracted = vm_extract_tag(flags);
        assert_eq!(extracted, tag);

        let addr = vm
            .map_mach_vm_anonymous_lazy_tagged(
                0,
                (flags as u32 & VM_FLAGS_ANYWHERE) != 0,
                false,
                4096,
                0,
                VmProt::RW,
                extracted,
            )
            .expect("tagged mach_vm_allocate should succeed");

        assert_eq!(vm.vma_user_tag(addr), Some(tag));
        let info = vm
            .query_vm_region_info(addr)
            .expect("query_vm_region_info should return allocated region");
        assert_eq!(info.start_vaddr, addr);
        assert_eq!(info.size_bytes, 4096);
        assert_eq!(info.user_tag, tag);
        assert_eq!(vm_memory_tag_name(info.user_tag), vm_memory_tag_name(tag));
    }
}
