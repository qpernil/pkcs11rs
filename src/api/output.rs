//! Counted PKCS #11 outputs with a separate, exclusive destination.
//! In-place operations must finish reading their input before borrowing it for output.

use crate::{
    _from_raw_parts_mut, CK_ULONG, CK_ULONG_PTR, CKR_BUFFER_TOO_SMALL, CKR_DEVICE_ERROR, Error,
    as_mut,
};
use std::mem::MaybeUninit;

pub(crate) struct Output<'a, T: Copy> {
    data: *mut MaybeUninit<T>,
    count: &'a mut MaybeUninit<CK_ULONG>,
}

impl<'a, T: Copy> Output<'a, T> {
    /// # Safety
    /// The count slot and any non-null output must be exclusive and disjoint
    /// for 'a. For non-null output the count must be initialized to the
    /// writable capacity in elements. Neither output needs an initial value
    /// for a size query. Null and misaligned count pointers are rejected.
    pub(crate) unsafe fn new(data: *mut T, count: CK_ULONG_PTR) -> Result<Self, Error> {
        // SAFETY: the caller lends the count slot exclusively. MaybeUninit
        // permits an output-only count for a null-buffer query.
        let count = unsafe { as_mut(count.cast::<MaybeUninit<CK_ULONG>>()) }?;
        Ok(Self {
            data: data.cast(),
            count,
        })
    }

    /// A size query can use an upper bound when the exact size requires device I/O.
    pub(crate) fn answer_query(&mut self, size: CK_ULONG) -> bool {
        if self.data.is_null() {
            self.count.write(size);
            true
        } else {
            false
        }
    }

    fn fill(
        mut self,
        size: usize,
        write: impl FnOnce(&mut [MaybeUninit<T>]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let required = CK_ULONG::try_from(size).map_err(|_| CKR_DEVICE_ERROR)?;
        if self.answer_query(required) {
            return Ok(());
        }
        // SAFETY: non-null output implies an initialized capacity. Only
        // borrow the required prefix after comparing it against that capacity.
        let slots = unsafe {
            if *self.count.assume_init_ref() < required {
                self.count.write(required);
                return Err(CKR_BUFFER_TOO_SMALL.into());
            }
            _from_raw_parts_mut(self.data, size)?
        };
        write(slots)?;
        self.count.write(required);
        Ok(())
    }

    /// Defer side effects until the caller supplies sufficient space.
    pub(crate) fn write_with<B: AsRef<[T]>>(
        self,
        size: usize,
        produce: impl FnOnce() -> Result<B, Error>,
    ) -> Result<(), Error> {
        self.fill(size, |slots| {
            let value = produce()?;
            let values = value.as_ref();
            if values.len() != slots.len() {
                return Err(CKR_DEVICE_ERROR.into());
            }
            slots.write_copy_of_slice(values);
            Ok(())
        })
    }

    pub(crate) fn write(self, values: &[T]) -> Result<(), Error> {
        self.write_with(values.len(), || Ok(values))
    }

    pub(crate) fn write_list<S>(
        self,
        values: &[S],
        convert: impl Fn(&S) -> T,
    ) -> Result<(), Error> {
        self.fill(values.len(), |slots| {
            for (slot, value) in slots.iter_mut().zip(values) {
                slot.write(convert(value));
            }
            Ok(())
        })
    }
}
