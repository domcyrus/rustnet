use anyhow::Result;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
use std::env;

fn main() -> Result<()> {
    // The build dependency must be available on the host and the target
    // must be Linux (including cross builds for other Linux architectures).
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    if env::var("CARGO_CFG_TARGET_OS")? == "linux" {
        compile_ebpf_programs()?;
    }

    println!("cargo:rerun-if-changed=src/linux/ebpf/programs/");
    println!("cargo:rerun-if-changed=resources/ebpf/vmlinux/");

    Ok(())
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn get_vmlinux_header(arch: &str) -> Result<std::path::PathBuf> {
    use std::path::PathBuf;
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let bundled_dir = manifest_dir.join("resources/ebpf/vmlinux").join(arch);
    let bundled_file = bundled_dir.join("vmlinux.h");

    if bundled_file.exists() {
        println!("cargo:warning=Using bundled vmlinux.h for {}", arch);
        Ok(bundled_dir)
    } else {
        Err(anyhow::anyhow!(
            "Bundled vmlinux.h not found for architecture '{}'. Expected at: {}",
            arch,
            bundled_file.display()
        ))
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn compile_ebpf_programs() -> Result<()> {
    use anyhow::{Context, ensure};
    use libbpf_rs::{Linker, libbpf_sys};
    use std::{fs, path::PathBuf, process::Command};

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    let arch = env::var("CARGO_CFG_TARGET_ARCH")
        .expect("CARGO_CFG_TARGET_ARCH must be set in build script");

    // Map Rust arch names to eBPF target arch defines and vmlinux.h arch names
    let (target_arch_define, vmlinux_arch) = match arch.as_str() {
        "x86_64" => ("-D__TARGET_ARCH_x86", "x86"),
        "aarch64" => ("-D__TARGET_ARCH_arm64", "aarch64"),
        "arm" => ("-D__TARGET_ARCH_arm", "arm"),
        _ => ("-D__TARGET_ARCH_x86", "x86"), // fallback
    };

    let vmlinux_include_path = get_vmlinux_header(vmlinux_arch)?;

    // Use the same libbpf headers as the loader, including in cross builds.
    let include = out_dir.join("include");
    let bpf = include.join("bpf");
    fs::create_dir_all(&bpf)?;
    for (name, contents) in libbpf_sys::API_HEADERS {
        fs::write(bpf.join(name), contents)?;
    }

    for program in ["fentry", "kprobe", "task_file"] {
        let src = format!("src/linux/ebpf/programs/socket_tracker_{program}.bpf.c");
        let raw = out_dir.join(format!("{program}.o"));
        let object = out_dir.join(format!("socket_tracker_{program}.bpf.o"));
        let status = Command::new("clang")
            .arg("-I")
            .arg(&vmlinux_include_path)
            .arg(target_arch_define)
            .arg("-I")
            .arg(&include)
            .args(["-fno-stack-protector", "-g", "-O2", "-target", "bpf", "-c"])
            .arg(&src)
            .arg("-o")
            .arg(&raw)
            .status()
            .context("run clang to compile eBPF programs")?;
        ensure!(status.success(), "clang failed compiling {src}: {status}");

        // Keep CO-RE metadata but strip build-specific DWARF paths before embedding.
        let mut linker = Linker::new(&object)?;
        linker.add_file(&raw)?;
        linker.link().with_context(|| format!("link {src}"))?;
    }
    Ok(())
}
