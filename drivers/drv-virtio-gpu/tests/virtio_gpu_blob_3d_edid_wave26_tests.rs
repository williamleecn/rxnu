#![forbid(unsafe_code)]

use drv_virtio_gpu::consts::*;
use drv_virtio_gpu::edid::synthesize_vesa_edid_128;

#[test]
fn virtio_gpu_feature_bits_and_ctrl_commands() {
    assert_eq!(VIRTIO_GPU_F_VIRGL_LO, 1 << 0);
    assert_eq!(VIRTIO_GPU_F_EDID_LO, 1 << 1);
    assert_eq!(VIRTIO_GPU_F_RESOURCE_UUID_LO, 1 << 2);
    assert_eq!(VIRTIO_GPU_F_RESOURCE_BLOB_LO, 1 << 3);
    assert_eq!(VIRTIO_GPU_F_CONTEXT_INIT_LO, 1 << 4);
    assert_eq!(VIRTIO_GPU_FLAG_INFO_RING_IDX, 1 << 1);
    assert_eq!(VIRTIO_GPU_MAX_SCANOUTS, 16);

    assert_eq!(VIRTIO_GPU_CMD_RESOURCE_ASSIGN_UUID, 0x010B);
    assert_eq!(VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB, 0x010C);
    assert_eq!(VIRTIO_GPU_CMD_SET_SCANOUT_BLOB, 0x010D);
    assert_eq!(VIRTIO_GPU_CMD_CTX_CREATE, 0x0200);
    assert_eq!(VIRTIO_GPU_CMD_CTX_DESTROY, 0x0201);
    assert_eq!(VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE, 0x0202);
    assert_eq!(VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE, 0x0203);
    assert_eq!(VIRTIO_GPU_CMD_RESOURCE_CREATE_3D, 0x0204);
    assert_eq!(VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D, 0x0205);
    assert_eq!(VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D, 0x0206);
    assert_eq!(VIRTIO_GPU_CMD_SUBMIT_3D, 0x0207);
    assert_eq!(VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB, 0x0208);
    assert_eq!(VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB, 0x0209);
}

#[test]
fn virtio_gpu_responses_and_error_classifier() {
    assert_eq!(VIRTIO_GPU_RESP_OK_RESOURCE_UUID, 0x1105);
    assert_eq!(VIRTIO_GPU_RESP_OK_MAP_INFO, 0x1106);
    assert!(!virtio_gpu_is_error_resp(VIRTIO_GPU_RESP_OK_NODATA));
    assert!(!virtio_gpu_is_error_resp(VIRTIO_GPU_RESP_OK_EDID));
    assert!(!virtio_gpu_is_error_resp(VIRTIO_GPU_RESP_OK_RESOURCE_UUID));
    assert!(!virtio_gpu_is_error_resp(VIRTIO_GPU_RESP_OK_MAP_INFO));

    assert!(virtio_gpu_is_error_resp(VIRTIO_GPU_RESP_ERR_UNSPEC));
    assert!(virtio_gpu_is_error_resp(VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY));
    assert!(virtio_gpu_is_error_resp(VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID));
    assert!(virtio_gpu_is_error_resp(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID));
    assert!(virtio_gpu_is_error_resp(VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID));
    assert!(virtio_gpu_is_error_resp(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER));
    assert!(!virtio_gpu_is_error_resp(0x11FF));
    assert!(!virtio_gpu_is_error_resp(0x1206));
}

#[test]
fn virtio_gpu_format_bytes_per_pixel_lookup() {
    for fmt in [
        VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
        VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
        VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM,
        VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM,
        VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM,
        VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM,
        VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM,
        VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM,
    ] {
        assert_eq!(virtio_gpu_format_bytes_per_pixel(fmt), Some(4));
    }
    assert_eq!(virtio_gpu_format_bytes_per_pixel(0), None);
    assert_eq!(virtio_gpu_format_bytes_per_pixel(999), None);
}

#[test]
fn virtio_gpu_blob_map_cache_and_capset_constants() {
    assert_eq!(VIRTIO_GPU_BLOB_MEM_GUEST, 1);
    assert_eq!(VIRTIO_GPU_BLOB_MEM_HOST3D, 2);
    assert_eq!(VIRTIO_GPU_BLOB_MEM_HOST3D_GUEST, 3);

    assert_eq!(VIRTIO_GPU_BLOB_FLAG_USE_MAPPABLE, 0x0001);
    assert_eq!(VIRTIO_GPU_BLOB_FLAG_USE_SHAREABLE, 0x0002);
    assert_eq!(VIRTIO_GPU_BLOB_FLAG_USE_CROSS_DEVICE, 0x0004);

    assert_eq!(VIRTIO_GPU_MAP_CACHE_MASK, 0x0F);
    assert_eq!(VIRTIO_GPU_MAP_CACHE_NONE & VIRTIO_GPU_MAP_CACHE_MASK, 0x00);
    assert_eq!(VIRTIO_GPU_MAP_CACHE_CACHED & VIRTIO_GPU_MAP_CACHE_MASK, 0x01);
    assert_eq!(VIRTIO_GPU_MAP_CACHE_UNCACHED & VIRTIO_GPU_MAP_CACHE_MASK, 0x02);
    assert_eq!(VIRTIO_GPU_MAP_CACHE_WC & VIRTIO_GPU_MAP_CACHE_MASK, 0x03);

    assert_eq!(VIRTIO_GPU_CAPSET_VIRGL, 1);
    assert_eq!(VIRTIO_GPU_CAPSET_VIRGL2, 2);
    assert_eq!(VIRTIO_GPU_CAPSET_GFXSTREAM_VULKAN, 3);
    assert_eq!(VIRTIO_GPU_CAPSET_VENUS, 4);
    assert_eq!(VIRTIO_GPU_CAPSET_CROSS_DOMAIN, 5);
    assert_eq!(VIRTIO_GPU_CAPSET_DRM, 6);
    assert_eq!(VIRTIO_GPU_CONTEXT_INIT_CAPSET_ID_MASK, 0x0000_00FF);
}

#[test]
fn edid_14_constants_and_tags() {
    assert_eq!(EDID_BLOCK_BYTES, 128);
    assert_eq!(EDID_HEADER_MAGIC, [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
    assert_eq!(EDID_EXT_TAG_CEA_861, 0x02);
    assert_eq!(EDID_EXT_TAG_VTB, 0x10);
    assert_eq!(EDID_EXT_TAG_DI, 0x40);
    assert_eq!(EDID_EXT_TAG_LS, 0x50);
    assert_eq!(EDID_EXT_TAG_DISPLAYID, 0x70);
    assert_eq!(EDID_EXT_TAG_BLOCK_MAP, 0xF0);

    assert_eq!(EDID_DESC_TAG_SERIAL, 0xFF);
    assert_eq!(EDID_DESC_TAG_ASCII, 0xFE);
    assert_eq!(EDID_DESC_TAG_RANGE_LIMITS, 0xFD);
    assert_eq!(EDID_DESC_TAG_MONITOR_NAME, 0xFC);
    assert_eq!(EDID_DESC_TAG_COLOR_POINT, 0xFB);
    assert_eq!(EDID_DESC_TAG_STD_TIMINGS, 0xFA);
    assert_eq!(EDID_DESC_TAG_DUMMY, 0x10);
}

#[test]
fn verify_edid_128_checksum_accepts_valid_and_rejects_corrupt() {
    let valid = synthesize_vesa_edid_128(1920, 1080);
    assert!(verify_edid_128_checksum(&valid));

    let mut bad_checksum = valid;
    bad_checksum[127] = bad_checksum[127].wrapping_add(1);
    assert!(!verify_edid_128_checksum(&bad_checksum));

    let mut bad_magic = valid;
    bad_magic[0] = 0xAA;
    assert!(!verify_edid_128_checksum(&bad_magic));
}
