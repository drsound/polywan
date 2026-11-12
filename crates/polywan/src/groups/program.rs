//! The group programs (FR-GRP-1, S7a): six `cgroup/sock_create`
//! instructions generated at run time, which write a group's value into
//! the PolyWAN field of every socket's mark and keep every other bit,
//! wrapped in a minimal ELF object for the loader's safe API, with no
//! compiler and no `unsafe` code. Also the inert program of the
//! availability test (`r0 = 1; exit`).
//!
//! The encoding below is frozen within 2.x (design note 14, F11): the
//! kernel's tag of a pinned link's program is compared with the tag of the
//! program PolyWAN loads now, so a changed encoding would make every
//! surviving pin look foreign to the next release. The unit test pins the
//! bytes.
//!
//! Every function that calls `bpf()` runs on a blocking thread, never on
//! the routing executor (IMPL-4).

use std::fs::File;
use std::io;
use std::os::fd::AsFd;

use aya::programs::links::FdLink;
use aya::programs::{CgroupAttachMode, CgroupSock, ProgramError};
use aya::util::KernelVersion;
use aya::{Ebpf, EbpfError, EbpfLoader};

use crate::model::{FieldValue, FwMask};

/// `struct bpf_sock`'s `mark` field (uapi: `bound_dev_if`, `family`,
/// `type`, `protocol`, `mark`, each a `__u32`).
const MARK_OFFSET: i16 = 16;

const LDX_W: u8 = 0x61; // BPF_LDX | BPF_MEM | BPF_W
const AND32_K: u8 = 0x54; // BPF_ALU | BPF_AND | BPF_K
const OR32_K: u8 = 0x44; // BPF_ALU | BPF_OR | BPF_K
const STX_W: u8 = 0x63; // BPF_STX | BPF_MEM | BPF_W
const MOV64_K: u8 = 0xb7; // BPF_ALU64 | BPF_MOV | BPF_K
const EXIT: u8 = 0x95; // BPF_JMP | BPF_EXIT

/// The kernel's name of a group program and of the inert test program
/// (at most 15 bytes), which `bpftool prog` shows.
pub const GROUP_NAME: &str = "polywan_group";
pub const INERT_NAME: &str = "polywan_test";

fn insn(op: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0] = op;
    b[1] = (src << 4) | dst;
    b[2..4].copy_from_slice(&off.to_le_bytes());
    b[4..8].copy_from_slice(&imm.to_le_bytes());
    b
}

/// The group program for `value` under `mask`, as `ip vrf exec` builds its
/// own (iproute2's ipvrf.c) plus the mask that keeps foreign bits (INV-7):
///
/// ```text
/// r2 = *(u32 *)(r1 + mark)
/// w2 &= ~fwmark_mask
/// w2 |= encode(value)
/// *(u32 *)(r1 + mark) = r2
/// r0 = 1          (allow the socket)
/// exit
/// ```
pub fn instructions(mask: FwMask, value: FieldValue) -> Vec<u8> {
    [
        insn(LDX_W, 2, 1, MARK_OFFSET, 0),
        insn(AND32_K, 2, 0, 0, !mask.mask() as i32),
        insn(OR32_K, 2, 0, 0, mask.encode(value) as i32),
        insn(STX_W, 1, 2, MARK_OFFSET, 0),
        insn(MOV64_K, 0, 0, 0, 1),
        insn(EXIT, 0, 0, 0, 0),
    ]
    .concat()
}

/// The inert program of the availability test: it changes no socket.
pub fn inert() -> Vec<u8> {
    [insn(MOV64_K, 0, 0, 0, 1), insn(EXIT, 0, 0, 0, 0)].concat()
}

/// A relocatable ELF object that the loader parses: `code` in section
/// `cgroup/sock_create` under a global function symbol `name`, and the
/// license the kernel requires.
pub fn elf(name: &str, code: &[u8]) -> Vec<u8> {
    use object::write::{Object, Symbol, SymbolSection};
    use object::{Architecture, BinaryFormat, Endianness, SectionKind, SymbolFlags, SymbolKind, SymbolScope};
    let mut obj = Object::new(BinaryFormat::Elf, Architecture::Bpf, Endianness::Little);
    let text = obj.add_section(Vec::new(), b"cgroup/sock_create".to_vec(), SectionKind::Text);
    let offset = obj.append_section_data(text, code, 8);
    obj.add_symbol(Symbol {
        name: name.as_bytes().to_vec(),
        value: offset,
        size: code.len() as u64,
        kind: SymbolKind::Text,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Section(text),
        flags: SymbolFlags::None,
    });
    let license = obj.add_section(Vec::new(), b"license".to_vec(), SectionKind::Data);
    obj.append_section_data(license, b"GPL\0", 1);
    // Writing an object built in memory, with one text and one data
    // section, cannot fail.
    obj.write().expect("the group program's ELF object")
}

/// Why a program could not be loaded or attached, with the system call
/// and its error where one failed (the availability test classifies by
/// them, design note 14 F7).
#[derive(Debug)]
pub enum Error {
    /// A system call failed: its name as the loader reports it.
    Syscall { call: &'static str, error: io::Error },
    /// The verifier refused the program (never for these instructions on a
    /// kernel that has groups: a kernel or loader defect).
    Verifier { error: io::Error, log: String },
    /// The loader would attach with `BPF_PROG_ATTACH`, which creates no
    /// link to pin and outlives the process (C1): it reads the running
    /// kernel's version as older than 5.7, or cannot read it.
    LoaderCannotLink { version: Option<String> },
    /// Anything else the loader reported.
    Loader(String),
}

impl Error {
    /// The errno of a failed system call, if that is what failed.
    pub fn errno(&self) -> Option<i32> {
        match self {
            Error::Syscall { error, .. } | Error::Verifier { error, .. } => error.raw_os_error(),
            _ => None,
        }
    }

    /// The failed system call's name.
    pub fn call(&self) -> Option<&'static str> {
        match self {
            Error::Syscall { call, .. } => Some(call),
            Error::Verifier { .. } => Some("bpf_prog_load"),
            _ => None,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Syscall { call, error } => write!(f, "{call}: {error}"),
            Error::Verifier { error, log } => {
                write!(f, "the kernel's verifier refused the program ({error}): {}", log.trim())
            }
            Error::LoaderCannotLink { version: Some(v) } => write!(
                f,
                "the eBPF loader reads the kernel's version as {v}, older than 5.7, and would attach without a link"
            ),
            Error::LoaderCannotLink { version: None } => {
                f.write_str("the eBPF loader cannot read the kernel's version, and would attach without a link")
            }
            Error::Loader(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for Error {}

impl From<ProgramError> for Error {
    fn from(e: ProgramError) -> Error {
        match e {
            ProgramError::SyscallError(s) => Error::Syscall {
                call: s.call,
                error: s.io_error,
            },
            // A refusal before verification (EPERM without CAP_BPF) comes
            // with an empty log: the system call failed.
            ProgramError::LoadError { io_error, verifier_log } => match verifier_log.to_string() {
                log if log.trim().is_empty() => Error::Syscall {
                    call: "bpf_prog_load",
                    error: io_error,
                },
                log => Error::Verifier { error: io_error, log },
            },
            other => Error::Loader(other.to_string()),
        }
    }
}

impl From<EbpfError> for Error {
    fn from(e: EbpfError) -> Error {
        match e {
            EbpfError::ProgramError(p) => p.into(),
            other => Error::Loader(other.to_string()),
        }
    }
}

/// A program loaded into the running kernel (verified), ready to attach.
/// Dropping it closes the program's descriptor; links already pinned keep
/// it alive in the kernel.
pub struct Loaded {
    ebpf: Ebpf,
    name: &'static str,
    tag: u64,
}

impl std::fmt::Debug for Loaded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Loaded({}, tag {:016x})", self.name, self.tag)
    }
}

/// Loads `code` under `name`. The kernel computes the tag from the
/// instructions it verified, so it is compared only with other programs
/// loaded on the running kernel, never with a constant (M1: the same
/// instructions get different tags on 6.1 and 7.1).
pub fn load(name: &'static str, code: &[u8]) -> Result<Loaded, Error> {
    // No BTF: the program needs no relocation, and parsing the kernel's
    // BTF would only cost time.
    let mut ebpf = EbpfLoader::new().btf(None).load(&elf(name, code))?;
    let prog = program(&mut ebpf, name)?;
    prog.load()?;
    let tag = prog.info()?.tag();
    Ok(Loaded { ebpf, name, tag })
}

/// The group program for `value` under `mask`, loaded.
pub fn load_group(mask: FwMask, value: FieldValue) -> Result<Loaded, Error> {
    load(GROUP_NAME, &instructions(mask, value))
}

/// The inert program, loaded.
pub fn load_inert() -> Result<Loaded, Error> {
    load(INERT_NAME, &inert())
}

fn program<'a>(ebpf: &'a mut Ebpf, name: &str) -> Result<&'a mut CgroupSock, Error> {
    let prog = ebpf
        .program_mut(name)
        .ok_or_else(|| Error::Loader(format!("the generated object has no program {name}")))?;
    Ok(prog.try_into()?)
}

/// Whether the loader will create a link: aya attaches cgroup programs
/// with `BPF_LINK_CREATE` only when it reads the kernel's version as 5.7
/// or later, and otherwise with `BPF_PROG_ATTACH`, whose attachment has no
/// link to pin and outlives a killed process (C1). The loader caches the
/// version per thread: call this on the thread that attaches, as
/// [`Loaded::attach`] does.
pub fn loader_creates_links() -> Result<(), Error> {
    match KernelVersion::current() {
        Ok(v) if v >= KernelVersion::new(5, 7, 0) => Ok(()),
        Ok(v) => Err(Error::LoaderCannotLink {
            version: Some(v.to_string()),
        }),
        Err(_) => Err(Error::LoaderCannotLink { version: None }),
    }
}

impl Loaded {
    /// The kernel's tag of this program.
    pub fn tag(&self) -> u64 {
        self.tag
    }

    /// Attaches the program to the control group whose directory `cgroup`
    /// holds open, without `BPF_F_ALLOW_MULTI` (which the kernel refuses
    /// for links, S7a), and returns the link, unpinned: dropping it
    /// detaches the program. Never attaches when the loader would not
    /// create a link (C1).
    pub fn attach(&mut self, cgroup: &File) -> Result<FdLink, Error> {
        loader_creates_links()?;
        let prog = program(&mut self.ebpf, self.name)?;
        let id = prog.attach(cgroup.as_fd(), CgroupAttachMode::Single)?;
        let link = prog.take_link(id)?;
        FdLink::try_from(link).map_err(|e| Error::Loader(format!("the loader created no link: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Number;

    /// The encoding is frozen within 2.x (F11): these bytes are what every
    /// 2.x release loads for group 1 under the default mask.
    #[test]
    fn fr_grp_1_group_program_bytes_are_frozen() {
        let g1 = FieldValue::group(Number::new(1).unwrap());
        let code = instructions(FwMask::DEFAULT, g1);
        assert_eq!(code.len(), 6 * 8);
        let expected: [[u8; 8]; 6] = [
            [0x61, 0x12, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0x54, 0x02, 0x00, 0x00, 0xff, 0xff, 0xff, 0x00],
            [0x44, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa1],
            [0x63, 0x21, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0xb7, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00],
            [0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ];
        assert_eq!(code, expected.concat());
        assert_eq!(inert(), [expected[4], expected[5]].concat());
    }

    /// The masked write keeps every bit outside the field (INV-7), for a
    /// mask that is not the default.
    #[test]
    fn fr_grp_1_masked_write_under_another_mask() {
        let mask = FwMask::new(0x00ff_0000).unwrap();
        let g31 = FieldValue::group(Number::new(31).unwrap());
        let code = instructions(mask, g31);
        let imm = |i: usize| i32::from_le_bytes(code[i * 8 + 4..i * 8 + 8].try_into().unwrap()) as u32;
        assert_eq!(imm(1), 0xff00_ffff);
        assert_eq!(imm(2), 0x00bf_0000);
        // What the kernel computes for a socket that already has a mark.
        let mark = 0x1234_5678u32;
        assert_eq!((mark & imm(1)) | imm(2), 0x12bf_5678);
    }

    /// The object holds the program under its symbol in the section that
    /// makes the loader treat it as `cgroup/sock_create`.
    #[test]
    fn fr_grp_1_elf_wraps_the_instructions() {
        use object::{Object, ObjectSection, ObjectSymbol};
        let code = instructions(FwMask::DEFAULT, FieldValue::group(Number::new(2).unwrap()));
        let bytes = elf(GROUP_NAME, &code);
        let file = object::File::parse(&*bytes).unwrap();
        let section = file.section_by_name("cgroup/sock_create").unwrap();
        assert_eq!(section.data().unwrap(), &code[..]);
        let symbol = file.symbols().find(|s| s.name() == Ok(GROUP_NAME)).unwrap();
        assert_eq!(symbol.size(), 48);
        assert_eq!(file.section_by_name("license").unwrap().data().unwrap(), b"GPL\0");
        assert!(GROUP_NAME.len() < 16 && INERT_NAME.len() < 16);
    }
}
