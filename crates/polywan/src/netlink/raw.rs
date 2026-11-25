//! The netlink framing PolyWAN reads and writes by hand on the sockets it
//! does not open through a crate (ctnetlink, nf_tables dumps, WireGuard,
//! socket diagnostics): a datagram's messages, the status word of
//! `NLMSG_ERROR` and `NLMSG_DONE`, a request's header and attributes.

/// `struct nlmsghdr`: length, type, flags, sequence number, port id.
pub(super) const NLMSG_HEADER: usize = 16;

/// One message of a datagram.
pub(super) struct Part<'a> {
    pub kind: u16,
    pub flags: u16,
    pub seq: u32,
    pub payload: &'a [u8],
}

/// A datagram whose framing is broken: `"message length"` (a message
/// shorter than its header or longer than what is left) or
/// `"trailing bytes"` (bytes after the last message, too few for a
/// header, where the reader refuses them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Malformed(pub &'static str);

/// The messages of `datagram`, in order: a message whose length does not
/// fit yields an error and ends the iteration; bytes after the last
/// message, too few for a header, yield an error when `refuse_trailing`
/// and are ignored otherwise.
pub(super) fn parts(datagram: &[u8], refuse_trailing: bool) -> Parts<'_> {
    Parts {
        datagram,
        off: 0,
        refuse_trailing,
        ended: false,
    }
}

/// See [`parts`].
pub(super) struct Parts<'a> {
    datagram: &'a [u8],
    off: usize,
    refuse_trailing: bool,
    ended: bool,
}

impl<'a> Iterator for Parts<'a> {
    type Item = Result<Part<'a>, Malformed>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ended {
            return None;
        }
        let (d, off) = (self.datagram, self.off);
        if off + NLMSG_HEADER > d.len() {
            self.ended = true;
            return (self.refuse_trailing && off < d.len()).then_some(Err(Malformed("trailing bytes")));
        }
        let word = |at: usize| u32::from_ne_bytes(d[off + at..off + at + 4].try_into().expect("four bytes"));
        let len = word(0) as usize;
        // Not `off + len`: on 32 bits a length near 4 GiB would wrap.
        if len < NLMSG_HEADER || len > d.len() - off {
            self.ended = true;
            return Some(Err(Malformed("message length")));
        }
        self.off += (len + 3) & !3;
        Some(Ok(Part {
            kind: u16::from_ne_bytes([d[off + 4], d[off + 5]]),
            flags: u16::from_ne_bytes([d[off + 6], d[off + 7]]),
            seq: word(8),
            payload: &d[off + NLMSG_HEADER..off + len],
        }))
    }
}

/// The status word of an `NLMSG_ERROR` or of an `NLMSG_DONE` (0, or a
/// negative errno); `None` when the payload is too short for it.
pub(super) fn status(payload: &[u8]) -> Option<i32> {
    payload
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(i32::from_ne_bytes)
}

/// Appends a request's header and the family's own 4-byte header (`sub`:
/// `nfgenmsg`, `genlmsghdr`, or the start of `inet_diag_req_v2`), for a
/// message of `len` bytes in all.
pub(super) fn header(out: &mut Vec<u8>, len: usize, kind: u16, flags: u16, seq: u32, sub: [u8; 4]) {
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(&sub);
}

/// A request: its header, the family's 4-byte header `sub`, attributes.
pub(super) fn message(kind: u16, flags: u16, seq: u32, sub: [u8; 4], attrs: &[u8]) -> Vec<u8> {
    let len = NLMSG_HEADER + sub.len() + attrs.len();
    let mut m = Vec::with_capacity(len);
    header(&mut m, len, kind, flags, seq, sub);
    m.extend_from_slice(attrs);
    m
}

/// Appends an attribute, padded to four bytes.
pub(super) fn attribute(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn done(seq: u32) -> Vec<u8> {
        message(3, 2, seq, 0i32.to_ne_bytes(), &[])
    }

    #[test]
    fn trailing_bytes_are_refused_only_when_asked() {
        let mut d = done(1);
        d.extend(done(2));
        d.extend_from_slice(&[1u8, 2, 3]);
        let seqs = |refuse| -> Vec<Result<u32, Malformed>> { parts(&d, refuse).map(|p| p.map(|p| p.seq)).collect() };
        assert_eq!(seqs(false), [Ok(1), Ok(2)]);
        assert_eq!(seqs(true), [Ok(1), Ok(2), Err(Malformed("trailing bytes"))]);
        // A length past the datagram ends the iteration after the messages
        // before it.
        let mut d = done(1);
        d.extend(done(2));
        d[20..24].copy_from_slice(&64u32.to_ne_bytes());
        let got: Vec<_> = parts(&d, true).map(|p| p.map(|p| p.seq)).collect();
        assert_eq!(got, [Ok(1), Err(Malformed("message length"))]);
        // The largest length, which `off + len` would wrap on 32 bits.
        d[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());
        let got: Vec<_> = parts(&d, true).map(|p| p.map(|p| p.seq)).collect();
        assert_eq!(got, [Ok(1), Err(Malformed("message length"))]);
        assert_eq!(status(&[0u8; 3]), None);
        assert_eq!(status(&(-90i32).to_ne_bytes()), Some(-90));
    }
}
