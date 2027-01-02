#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::iodmacommand_iomapper_memdesc_darwin25::*;

#[test]
fn dma_command_64bit_segments_split_and_cap() {
    assert_eq!(K_IO_DMA_MAP_OPTION_MAPPED, 0);
    assert_eq!(K_IO_DMA_MAP_OPTION_BYPASSED, 1);
    assert_eq!(K_IO_DMA_MAP_OPTION_NON_COHERENT, 2);
    assert_eq!(K_IO_DMA_MAP_OPTION_TYPE_MASK, 0x0F);
    assert_eq!(K_IO_DMA_MAP_OPTION_ITERATE_ONLY, 0x40);

    let cmd = IoDmaCommand::with_specification(DmaSegmentOptions {
        num_address_bits: 64,
        max_segment_size: 0x1000,
        max_transfer_size: 0x2800,
        alignment: 0x10,
        alignment_length: 1,
        alignment_internal_segments: 1,
        mapping_options: K_IO_DMA_MAP_OPTION_MAPPED | K_IO_DMA_MAP_OPTION_ITERATE_ONLY,
    })
    .unwrap();
    assert_eq!(cmd.options.mapping_type(), K_IO_DMA_MAP_OPTION_MAPPED);
    assert!(cmd.options.is_iterate_only());

    let runs = [
        Segment64 { iovm_addr: 0x1_0000_0000, length: 0x2400 },
        Segment64 { iovm_addr: 0x2_0000_0000, length: 0x1000 },
    ];
    let (segs, total) = cmd.gen_iovm_segments_64(&runs, 0, 8).unwrap();
    assert_eq!(total, 0x2800);
    assert_eq!(segs.len(), 4);
    assert_eq!(segs[0], Segment64 { iovm_addr: 0x1_0000_0000, length: 0x1000 });
    assert_eq!(segs[3], Segment64 { iovm_addr: 0x2_0000_0000, length: 0x0400 });
}

#[test]
fn dma_command_32bit_rejects_high_addresses() {
    let cmd32 = IoDmaCommand::with_specification(DmaSegmentOptions {
        num_address_bits: 32,
        max_segment_size: 0x2000,
        max_transfer_size: 0,
        alignment: 1,
        alignment_length: 1,
        alignment_internal_segments: 1,
        mapping_options: K_IO_DMA_MAP_OPTION_BYPASSED,
    })
    .unwrap();

    let ok_runs = [Segment64 { iovm_addr: 0x8000_0000, length: 0x3000 }];
    let (s32, total) = cmd32.gen_iovm_segments_32(&ok_runs, 0, 4).unwrap();
    assert_eq!(total, 0x3000);
    assert_eq!(
        s32,
        vec![
            Segment32 { iovm_addr: 0x8000_0000, length: 0x2000 },
            Segment32 { iovm_addr: 0x8000_2000, length: 0x1000 },
        ]
    );

    let hi_runs = [Segment64 { iovm_addr: 0x1_0000_0000, length: 0x1000 }];
    assert!(matches!(
        cmd32.gen_iovm_segments_32(&hi_runs, 0, 4),
        Err(DmaCommandError::AddressExceedsBits { num_bits: 32, .. })
    ));
}

#[test]
fn dma_command_rejects_bad_alignment_and_bits() {
    assert!(matches!(
        IoDmaCommand::with_specification(DmaSegmentOptions {
            num_address_bits: 48,
            max_segment_size: 0x1000,
            max_transfer_size: 0,
            alignment: 1,
            alignment_length: 1,
            alignment_internal_segments: 1,
            mapping_options: 0,
        }),
        Err(DmaCommandError::InvalidAddressBits(48))
    ));
    let aligned = IoDmaCommand::with_specification(DmaSegmentOptions {
        num_address_bits: 64,
        max_segment_size: 0x1000,
        max_transfer_size: 0,
        alignment: 0x100,
        alignment_length: 1,
        alignment_internal_segments: 1,
        mapping_options: 0,
    })
    .unwrap();
    assert!(matches!(
        aligned.gen_iovm_segments_64(&[Segment64 { iovm_addr: 0x1010, length: 0x100 }], 0, 4),
        Err(DmaCommandError::UnalignedSegment { addr: 0x1010, alignment: 0x100 })
    ));
}

#[test]
fn iomapper_alloc_map_translate_and_free_coalesce() {
    let mapper = IoMapper::new(0x1000_0000, 4, 0x1000).unwrap();
    let iova1 = mapper.iovm_map_memory(&[0x9_0000, 0xA_0000]).unwrap();
    assert_eq!(iova1, 0x1000_0000);
    assert_eq!(mapper.map_to_physical_address(iova1 + 0x123), Some(0x9_0123));
    assert_eq!(mapper.map_to_physical_address(iova1 + 0x1456), Some(0xA_0456));

    let iova2 = mapper.iovm_alloc(2).unwrap();
    assert_eq!(iova2, 0x1000_2000);
    assert_eq!(mapper.iovm_alloc(1), Err(IoMapperError::ApertureExhausted));

    mapper.iovm_free(iova1, 2).unwrap();
    assert_eq!(mapper.map_to_physical_address(iova1), None);
    mapper.iovm_free(iova2, 2).unwrap();

    // Coalesced full 4-page allocation succeeds again.
    let iova_full = mapper.iovm_alloc(4).unwrap();
    assert_eq!(iova_full, 0x1000_0000);
}

#[test]
fn multi_memory_descriptor_reads_across_children() {
    let a = Arc::new(BufferMemoryDescriptor::from_vec(b"HELLO_".to_vec()));
    let b = Arc::new(BufferMemoryDescriptor::from_vec(b"DARWIN".to_vec()));
    let c = Arc::new(BufferMemoryDescriptor::from_vec(b"_25".to_vec()));
    let multi = IoMultiMemoryDescriptor::with_descriptors(vec![a, b, c]);

    assert_eq!(multi.descriptor_count(), 3);
    assert_eq!(multi.length(), 15);
    let mut buf = [0u8; 9];
    assert_eq!(multi.read_bytes(4, &mut buf), Ok(9));
    assert_eq!(&buf, b"O_DARWIN_");
    assert!(matches!(multi.read_bytes(10, &mut buf), Err(MemDescError::OutOfBounds { .. })));
}

#[test]
fn sub_memory_descriptor_enforces_bounds() {
    let parent = Arc::new(BufferMemoryDescriptor::from_vec(b"0123456789ABCDEF".to_vec()));
    let sub = IoSubMemoryDescriptor::with_sub_range(parent.clone(), 4, 6).unwrap();
    assert_eq!(sub.length(), 6);

    let mut out = [0u8; 4];
    assert_eq!(sub.read_bytes(2, &mut out), Ok(4));
    assert_eq!(&out, b"6789");

    assert!(matches!(sub.read_bytes(3, &mut out), Err(MemDescError::OutOfBounds { .. })));
    assert_eq!(
        IoSubMemoryDescriptor::with_sub_range(parent, 12, 8).err(),
        Some(MemDescError::InvalidSubRange)
    );
}

#[test]
fn guard_page_descriptor_rounds_up_and_faults_inside_multi() {
    let guard = Arc::new(IoGuardPageMemoryDescriptor::with_size(100, 0x1000).unwrap());
    assert_eq!(guard.length(), 0x1000);
    assert_eq!(guard.page_size(), 0x1000);

    let data = Arc::new(BufferMemoryDescriptor::from_vec(vec![0xAA; 16]));
    let multi = IoMultiMemoryDescriptor::with_descriptors(vec![data, guard]);

    let mut ok_buf = [0u8; 16];
    assert_eq!(multi.read_bytes(0, &mut ok_buf), Ok(16));
    assert_eq!(ok_buf, [0xAA; 16]);

    let mut fault_buf = [0u8; 4];
    assert_eq!(
        multi.read_bytes(14, &mut fault_buf),
        Err(MemDescError::GuardPageFault { offset: 0, len: 2 })
    );
}
