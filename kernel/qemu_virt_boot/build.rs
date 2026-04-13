use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/qemu_virt.S");
    println!("cargo:rerun-if-changed=linker/qemu_virt.ld");

    if !target_is_riscv() {
        return;
    }

    let out_dir = env_path("OUT_DIR");
    let manifest_root = manifest_dir();
    let source = manifest_root.join("src/qemu_virt.S");
    let linker_script = manifest_root.join("linker/qemu_virt.ld");
    let object = out_dir.join("qemu_virt.o");

    assemble_qemu_boot(&source, &object);

    println!("cargo:rustc-link-arg=-T{}", linker_script.display());
    println!("cargo:rustc-link-arg={}", object.display());
}

fn assemble_qemu_boot(source: &Path, object: &Path) {
    let (march, mabi) = riscv_arch_abi();

    if let Some(clang) = find_tool("clang") {
        run_checked(
            Command::new(clang)
                .arg("--target=riscv64-unknown-elf")
                .arg(format!("-march={march}"))
                .arg(format!("-mabi={mabi}"))
                .arg("-fno-pic")
                .arg("-fno-pie")
                .arg("-mno-relax")
                .arg("-c")
                .arg(source)
                .arg("-o")
                .arg(object),
            "clang RISC-V assembly",
        );
        return;
    }

    if let Some(gcc) = find_tool("riscv64-linux-gnu-gcc") {
        run_checked(
            Command::new(gcc)
                .arg(format!("-march={march}"))
                .arg(format!("-mabi={mabi}"))
                .arg("-fno-pic")
                .arg("-fno-pie")
                .arg("-mno-relax")
                .arg("-c")
                .arg(source)
                .arg("-o")
                .arg(object),
            "riscv64-linux-gnu-gcc assembly",
        );
        return;
    }

    if let Some(gcc) = find_tool("riscv64-unknown-elf-gcc") {
        run_checked(
            Command::new(gcc)
                .arg(format!("-march={march}"))
                .arg(format!("-mabi={mabi}"))
                .arg("-fno-pic")
                .arg("-fno-pie")
                .arg("-mno-relax")
                .arg("-c")
                .arg(source)
                .arg("-o")
                .arg(object),
            "riscv64-unknown-elf-gcc assembly",
        );
        return;
    }

    panic!(
        "no RISC-V assembler found; install clang or a riscv64 gcc cross toolchain to build qemu_virt_boot"
    );
}

fn run_checked(command: &mut Command, label: &str) {
    let status = match command.status() {
        Ok(status) => status,
        Err(error) => panic!("failed to invoke {label}: {error}"),
    };
    assert!(status.success(), "{label} exited with status {status}");
}

fn find_tool(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

fn manifest_dir() -> PathBuf {
    env_path("CARGO_MANIFEST_DIR")
}

fn target_is_riscv() -> bool {
    match env::var("TARGET") {
        Ok(target) => target.starts_with("riscv64"),
        Err(_) => false,
    }
}

fn riscv_arch_abi() -> (&'static str, &'static str) {
    ("rv64gc", "lp64d")
}

fn env_path(key: &str) -> PathBuf {
    match env::var_os(key) {
        Some(value) => PathBuf::from(value),
        None => panic!("{key} is not set"),
    }
}
