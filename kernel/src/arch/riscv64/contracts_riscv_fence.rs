#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataFenceOrdering {
    LoadLoad,
    AcquireRelease,
    Full,
}

mod sealed {
    pub trait Sealed {}
}

pub trait DataFenceToken: sealed::Sealed + Copy + Clone + Default + Eq + PartialEq {
    const ORDERING: DataFenceOrdering;
}

pub trait InstructionSyncToken: sealed::Sealed + Copy + Clone + Default + Eq + PartialEq {}

pub trait TranslationFenceToken: sealed::Sealed + Copy + Clone + Default + Eq + PartialEq {}

macro_rules! define_data_token {
    ($name:ident, $ordering:expr, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub struct $name;

        impl sealed::Sealed for $name {}
        impl DataFenceToken for $name {
            const ORDERING: DataFenceOrdering = $ordering;
        }
    };
}

macro_rules! define_sync_token {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub struct $name;

        impl sealed::Sealed for $name {}
        impl InstructionSyncToken for $name {}
        impl TranslationFenceToken for $name {}
    };
}

define_data_token!(
    FenceLoadLoad,
    DataFenceOrdering::LoadLoad,
    "Approves `fence r, r`."
);
define_data_token!(
    FenceAcqRel,
    DataFenceOrdering::AcquireRelease,
    "Approves `fence rw, rw`."
);
define_data_token!(
    FenceFull,
    DataFenceOrdering::Full,
    "Approves `fence iorw, iorw`."
);
define_sync_token!(
    FenceISync,
    "Approves `fence.i` and `sfence.vma` synchronization."
);

#[cfg(test)]
mod tests {
    use super::{DataFenceOrdering, DataFenceToken, FenceAcqRel, FenceFull, FenceLoadLoad};

    #[test]
    fn sealed_tokens_bind_to_expected_orderings() {
        assert_eq!(FenceLoadLoad::ORDERING, DataFenceOrdering::LoadLoad);
        assert_eq!(FenceAcqRel::ORDERING, DataFenceOrdering::AcquireRelease);
        assert_eq!(FenceFull::ORDERING, DataFenceOrdering::Full);
    }
}
