//! S7a, variant (i): the program in Rust (aya-ebpf). The question is whether
//! it can be written without `unsafe`; every `unsafe` below is required by
//! the API as it is (raw `*mut bpf_sock`, volatile reads of the globals).
#![no_std]
#![no_main]

use aya_ebpf::{macros::cgroup_sock, programs::SockContext};

#[unsafe(no_mangle)]
static MASK: u32 = 0;
#[unsafe(no_mangle)]
static VALUE: u32 = 0;

#[cgroup_sock(sock_create)]
pub fn s7mark(ctx: SockContext) -> i32 {
    // SAFETY: the verifier checks every context access; the globals are
    // read volatile so that the loader's values are not folded away.
    unsafe {
        let mask = core::ptr::read_volatile(&MASK);
        let value = core::ptr::read_volatile(&VALUE);
        let sk = ctx.sock;
        (*sk).mark = ((*sk).mark & !mask) | value;
    }
    1
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
pub static LICENSE: [u8; 4] = *b"GPL\0";
