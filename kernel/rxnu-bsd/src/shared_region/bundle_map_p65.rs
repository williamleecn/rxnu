#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — shared region map_and_slide_2_np helpers.

use super::*;

impl SharedRegionState {
    pub fn install_bundle_into(
        &mut self,
        target_vm: &mut TaskVmSpace,
        bundle: Arc<LazySharedRegionBundle>,
    ) -> BsdResult<()> {
        attach_lazy_shared_region_bundle(target_vm, &bundle)?;
        self.mapped_start_address = Some(bundle.lowest_mapped);
        self.slide_bytes = bundle.primary_slide;
        self.cache_uuid = bundle.cache_uuid;
        self.has_validated_header = bundle.has_header;
        self.segment_count = bundle.segments.len() as u32;
        self.bundle = Some(bundle);
        Ok(())
    }

    /// Lazily maps & registers shared cache segments directly into `caller_vm` (`0` upfront frames!).
    pub fn map_and_slide_2_np_direct(
        &mut self,
        caller_vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
        telemetry: Option<&SharedRegionTelemetry>,
    ) -> BsdResult<()> {
        if self.mapped_start_address.is_some() {
            return Ok(());
        }
        let bundle = Self::build_lazy_bundle(
            caller_vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            telemetry,
        )?;
        self.install_bundle_into(caller_vm, bundle)
    }

    /// Maps & slides shared cache pages lazily into `shared_region_vm` while reading input
    /// descriptors from `caller_vm`!
    #[allow(clippy::too_many_arguments)]
    pub fn map_and_slide_2_np_into(
        &mut self,
        caller_vm: &mut TaskVmSpace,
        shared_region_vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
    ) -> BsdResult<()> {
        self.map_and_slide_2_np_into_with_telemetry(
            caller_vm,
            shared_region_vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn map_and_slide_2_np_into_with_telemetry(
        &mut self,
        caller_vm: &mut TaskVmSpace,
        shared_region_vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
        telemetry: Option<&SharedRegionTelemetry>,
    ) -> BsdResult<()> {
        if self.mapped_start_address.is_some() {
            return Ok(());
        }
        let bundle = Self::build_lazy_bundle(
            caller_vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            telemetry,
        )?;
        self.install_bundle_into(shared_region_vm, bundle)
    }

    pub fn map_and_slide_2_np(
        &mut self,
        vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
    ) -> BsdResult<()> {
        self.map_and_slide_2_np_direct(
            vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            None,
        )
    }
}
