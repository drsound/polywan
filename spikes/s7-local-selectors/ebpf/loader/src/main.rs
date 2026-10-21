//! S7a loader: attaches a `cgroup/sock_create` program that writes
//! `(mark & !MASK) | VALUE` into every socket created in a cgroup.
//!
//! s7a-loader asm-elf OUT MASK VALUE
//!     write the generated ELF of the hand-assembled variant (inspection)
//! s7a-loader attach VARIANT CGROUP MASK VALUE [--pin-link PATH] [--pin-prog PATH] [--hold SECS]
//!     VARIANT: asm | c=OBJECT | aya=OBJECT
//!     without --pin-link the link lives as long as this process (--hold)
//! s7a-loader adopt PATH
//!     open a pinned link (restart adoption), print its program id
//! s7a-loader unpin PATH
//!     unpin a link: it is detached when the last descriptor closes
#![forbid(unsafe_code)]

use std::fs::File;
use std::time::Duration;

use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::{CgroupAttachMode, CgroupSock};
use aya::{Ebpf, EbpfLoader};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// `struct bpf_sock` field offset of `mark` (uapi: bound_dev_if, family,
/// type, protocol, mark).
const MARK_OFF: i16 = 16;

fn insn(op: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0] = op;
    b[1] = (src << 4) | dst;
    b[2..4].copy_from_slice(&off.to_le_bytes());
    b[4..8].copy_from_slice(&imm.to_le_bytes());
    b
}

/// The program, as `ip vrf exec` builds its own (iproute2 ipvrf.c), plus the
/// mask that keeps foreign bits (INV-7):
///   r2 = *(u32 *)(r1 + mark); w2 &= ~mask; w2 |= value;
///   *(u32 *)(r1 + mark) = r2; r0 = 1; exit
fn program(mask: u32, value: u32) -> Vec<u8> {
    const LDX_W: u8 = 0x61; // BPF_LDX | BPF_MEM | BPF_W
    const AND32_K: u8 = 0x54; // BPF_ALU | BPF_AND | BPF_K
    const OR32_K: u8 = 0x44; // BPF_ALU | BPF_OR | BPF_K
    const STX_W: u8 = 0x63; // BPF_STX | BPF_MEM | BPF_W
    const MOV64_K: u8 = 0xb7; // BPF_ALU64 | BPF_MOV | BPF_K
    const EXIT: u8 = 0x95; // BPF_JMP | BPF_EXIT
    [
        insn(LDX_W, 2, 1, MARK_OFF, 0),
        insn(AND32_K, 2, 0, 0, !mask as i32),
        insn(OR32_K, 2, 0, 0, value as i32),
        insn(STX_W, 1, 2, MARK_OFF, 0),
        insn(MOV64_K, 0, 0, 0, 1),
        insn(EXIT, 0, 0, 0, 0),
    ]
    .concat()
}

/// A minimal relocatable ELF that aya can parse: the program in section
/// `cgroup/sock_create` with a global function symbol, and a license.
fn elf(mask: u32, value: u32) -> Res<Vec<u8>> {
    use object::write::{Object, Symbol, SymbolSection};
    use object::{Architecture, BinaryFormat, Endianness, SectionKind, SymbolFlags, SymbolKind, SymbolScope};
    let code = program(mask, value);
    let mut obj = Object::new(BinaryFormat::Elf, Architecture::Bpf, Endianness::Little);
    let text = obj.add_section(Vec::new(), b"cgroup/sock_create".to_vec(), SectionKind::Text);
    let off = obj.append_section_data(text, &code, 8);
    obj.add_symbol(Symbol {
        name: b"s7mark".to_vec(),
        value: off,
        size: code.len() as u64,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });
    let lic = obj.add_section(Vec::new(), b"license".to_vec(), SectionKind::Data);
    obj.append_section_data(lic, b"GPL\0", 1);
    Ok(obj.write()?)
}

fn num(s: &str) -> Res<u32> {
    Ok(match s.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16)?,
        None => s.parse()?,
    })
}

fn opt<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn attach(args: &[String]) -> Res<()> {
    let [variant, cgroup, mask, value, ..] = args else {
        return Err("attach VARIANT CGROUP MASK VALUE [--pin-link P] [--pin-prog P] [--hold S]".into());
    };
    let (mask, value) = (num(mask)?, num(value)?);
    if value & !mask != 0 {
        return Err("VALUE has bits outside MASK".into());
    }
    let mut bpf: Ebpf = match variant.split_once('=') {
        None if variant == "asm" => Ebpf::load(&elf(mask, value)?)?,
        Some(("c" | "aya", path)) => EbpfLoader::new()
            .override_global("MASK", &mask, true)
            .override_global("VALUE", &value, true)
            .load_file(path)?,
        _ => return Err(format!("unknown variant {variant}").into()),
    };
    let prog: &mut CgroupSock = bpf.program_mut("s7mark").ok_or("no program s7mark")?.try_into()?;
    prog.load()?;
    let info = prog.info()?;
    println!("loaded id={} tag={:x}", info.id(), info.tag());
    // With bpf_link (kernel 5.7+, both reference kernels) a cgroup attachment
    // always coexists with others, and the kernel rejects any flag in
    // BPF_LINK_CREATE: aya maps AllowMultiple to BPF_F_ALLOW_MULTI there and
    // gets EINVAL, so Single (flags 0) is the multi-attachment mode here.
    let link_id = prog.attach(File::open(cgroup)?, CgroupAttachMode::Single)?;
    println!("attached to {cgroup} (bpf_link)");
    if let Some(p) = opt(args, "--pin-prog") {
        prog.pin(p)?;
        println!("program pinned at {p}");
    }
    if let Some(p) = opt(args, "--pin-link") {
        let link: FdLink = prog.take_link(link_id)?.try_into()?;
        link.pin(p)?;
        println!("link pinned at {p}");
    }
    let hold = opt(args, "--hold").map(num).transpose()?.unwrap_or(0);
    std::thread::sleep(Duration::from_secs(hold.into()));
    println!("exiting");
    Ok(())
}

fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("asm-elf") if args.len() == 4 => {
            std::fs::write(&args[1], elf(num(&args[2])?, num(&args[3])?)?)?;
            Ok(())
        }
        Some("attach") => attach(&args[1..]),
        Some("adopt") if args.len() == 2 => {
            let link = PinnedLink::from_pin(&args[1])?;
            let fd: FdLink = link.into();
            println!("adopted pinned link {}: {fd:?}", args[1]);
            Ok(())
        }
        Some("unpin") if args.len() == 2 => {
            let link = PinnedLink::from_pin(&args[1])?;
            link.unpin()?;
            println!("unpinned {}", args[1]);
            Ok(())
        }
        _ => Err("usage: asm-elf | attach | adopt | unpin (see the source)".into()),
    }
}
