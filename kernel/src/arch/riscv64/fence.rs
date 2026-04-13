#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataFenceKind {
    Read,
    Write,
    ReadWrite,
    DeviceInput,
    DeviceOutput,
    DeviceIo,
    Full,
}

mod sealed {
    pub trait Sealed {}
}

pub trait DataFenceToken: sealed::Sealed + Copy + Clone + Default + Eq + PartialEq {
    const KIND: DataFenceKind;
}

pub trait InstructionFenceToken: sealed::Sealed + Copy + Clone + Default + Eq + PartialEq {}

pub trait SupervisorFenceToken: sealed::Sealed + Copy + Clone + Default + Eq + PartialEq {}

macro_rules! define_data_token {
    ($name:ident, $kind:expr, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub struct $name;

        impl sealed::Sealed for $name {}
        impl DataFenceToken for $name {
            const KIND: DataFenceKind = $kind;
        }
    };
}

macro_rules! define_marker_token {
    ($name:ident, $trait_name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
        pub struct $name;

        impl sealed::Sealed for $name {}
        impl $trait_name for $name {}
    };
}

define_data_token!(ReadFence, DataFenceKind::Read, "Approves `fence r, r`.");
define_data_token!(WriteFence, DataFenceKind::Write, "Approves `fence w, w`.");
define_data_token!(
    ReadWriteFence,
    DataFenceKind::ReadWrite,
    "Approves `fence rw, rw`."
);
define_data_token!(
    DeviceInputFence,
    DataFenceKind::DeviceInput,
    "Approves `fence i, i`."
);
define_data_token!(
    DeviceOutputFence,
    DataFenceKind::DeviceOutput,
    "Approves `fence o, o`."
);
define_data_token!(
    DeviceIoFence,
    DataFenceKind::DeviceIo,
    "Approves `fence io, io`."
);
define_data_token!(
    FullFence,
    DataFenceKind::Full,
    "Approves `fence iorw, iorw`."
);
define_marker_token!(
    InstructionFence,
    InstructionFenceToken,
    "Approves `fence.i`."
);
define_marker_token!(
    SupervisorFence,
    SupervisorFenceToken,
    "Approves `sfence.vma` variants."
);

#[cfg(test)]
mod tests {
    use super::{DataFenceKind, DataFenceToken, FullFence, ReadFence, ReadWriteFence};

    #[test]
    fn fence_tokens_bind_to_approved_kinds() {
        assert_eq!(ReadFence::KIND, DataFenceKind::Read);
        assert_eq!(ReadWriteFence::KIND, DataFenceKind::ReadWrite);
        assert_eq!(FullFence::KIND, DataFenceKind::Full);
    }
}
