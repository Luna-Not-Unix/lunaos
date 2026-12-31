// SPDX-License-Identifier: GPL-3.0-only
use core::ops::Range;

const POOL_SIZE_BITS: usize = 24;
pub(crate) const POOL_BYTES: usize = 1 << POOL_SIZE_BITS;
const MAX_OBJECTS: usize = 768;

pub(crate) struct ObjectAllocator {
    empty_slots: Range<usize>,
    pool_slot: usize,
    pool: sel4::cap::Untyped,
    allocated_objects: usize,
    allocated_bytes: usize,
    retained_frame_caps: usize,
    retained_page_table_caps: usize,
    uart_mmio_available: bool,
}

impl ObjectAllocator {
    pub(crate) fn new(bootinfo: &sel4::BootInfo, uart_paddr: usize) -> Self {
        let uart_mmio_available = bootinfo.untyped_list().iter().any(|desc| {
            let start = desc.paddr();
            let size = 1usize.checked_shl(desc.size_bits() as u32).unwrap_or(0);
            let end = start.saturating_add(size);
            desc.is_device() && uart_paddr >= start && uart_paddr < end
        });

        let (parent_index, parent_desc) = bootinfo
            .untyped_list()
            .iter()
            .enumerate()
            .filter(|(_, desc)| !desc.is_device())
            .max_by_key(|(_, desc)| desc.size_bits())
            .expect("no non-device kernel untyped available");

        assert!(
            parent_desc.size_bits() >= POOL_SIZE_BITS,
            "largest kernel untyped is too small for the 16 MiB bootstrap pool"
        );

        let mut empty_slots = bootinfo.empty().range();
        let pool_slot = empty_slots.next().expect("no empty CSpace slot for pool");
        let parent = bootinfo.untyped().index(parent_index).cap();

        parent
            .untyped_retype(
                &sel4::ObjectBlueprint::Untyped {
                    size_bits: POOL_SIZE_BITS,
                },
                &sel4::init_thread::slot::CNODE.cap().absolute_cptr_for_self(),
                pool_slot,
                1,
            )
            .expect("failed to carve bounded bootstrap pool");

        for slot_index in bootinfo.untyped().range() {
            let slot = sel4::init_thread::Slot::<sel4::cap_type::Untyped>::from_index(slot_index);
            sel4::init_thread::slot::CNODE
                .cap()
                .absolute_cptr(slot.cptr())
                .delete()
                .expect("failed to delete original boot untyped capability");
        }

        Self {
            empty_slots,
            pool_slot,
            pool: sel4::init_thread::Slot::<sel4::cap_type::Untyped>::from_index(pool_slot).cap(),
            allocated_objects: 0,
            allocated_bytes: 0,
            retained_frame_caps: 0,
            retained_page_table_caps: 0,
            uart_mmio_available,
        }
    }

    pub(crate) fn uart_mmio_available(&self) -> bool {
        self.uart_mmio_available
    }

    pub(crate) fn allocate_slot_index(&mut self) -> usize {
        self.empty_slots
            .next()
            .expect("bootstrap CSpace slot budget exhausted")
    }

    pub(crate) fn allocate(
        &mut self,
        blueprint: sel4::ObjectBlueprint,
    ) -> sel4::cap::Unspecified {
        let object_bytes = 1usize
            .checked_shl(blueprint.physical_size_bits() as u32)
            .expect("invalid kernel object size");
        assert!(
            self.allocated_objects < MAX_OBJECTS,
            "bootstrap object-count budget exceeded"
        );
        let next_bytes = self
            .allocated_bytes
            .checked_add(object_bytes)
            .expect("bootstrap byte accounting overflow");
        assert!(next_bytes <= POOL_BYTES, "bootstrap byte budget exceeded");

        let slot_index = self.allocate_slot_index();
        self.pool
            .untyped_retype(
                &blueprint,
                &sel4::init_thread::slot::CNODE.cap().absolute_cptr_for_self(),
                slot_index,
                1,
            )
            .expect("bounded bootstrap-pool retype failed");

        self.allocated_objects += 1;
        self.allocated_bytes = next_bytes;
        sel4::init_thread::Slot::from_index(slot_index).cap()
    }

    pub(crate) fn allocate_fixed_sized<T: sel4::CapTypeForObjectOfFixedSize>(
        &mut self,
    ) -> sel4::Cap<T> {
        self.allocate(T::object_blueprint()).cast()
    }

    pub(crate) fn allocate_variable_sized<T: sel4::CapTypeForObjectOfVariableSize>(
        &mut self,
        size_bits: usize,
    ) -> sel4::Cap<T> {
        self.allocate(T::object_blueprint(size_bits)).cast()
    }

    pub(crate) fn delete_cap<T: sel4::CapType>(&self, cap: sel4::Cap<T>) {
        sel4::init_thread::slot::CNODE
            .cap()
            .absolute_cptr(cap)
            .delete()
            .expect("failed to delete temporary bootstrap capability");
    }

    pub(crate) fn note_retained_frame(&mut self) {
        self.retained_frame_caps += 1;
    }

    pub(crate) fn note_retained_page_table(&mut self) {
        self.retained_page_table_caps += 1;
    }

    pub(crate) fn allocated_objects(&self) -> usize {
        self.allocated_objects
    }

    pub(crate) fn allocated_bytes(&self) -> usize {
        self.allocated_bytes
    }

    pub(crate) fn retained_frame_caps(&self) -> usize {
        self.retained_frame_caps
    }

    pub(crate) fn retained_page_table_caps(&self) -> usize {
        self.retained_page_table_caps
    }

    pub(crate) fn pool_slot(&self) -> usize {
        self.pool_slot
    }

    pub(crate) fn release_pool(&self) {
        self.delete_cap(self.pool);
    }
}
