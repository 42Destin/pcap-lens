use std::fmt;

pub struct Record<'a> {
    pub ts: f64,
    pub orig_len: u32,
    pub data: &'a [u8],
}

pub struct Capture<'a> {
    buf: &'a [u8],
    pos: usize,
    le: bool,
    nanos: bool,
    pub linktype: u32,
}

#[derive(Debug)]
pub enum Error {
    TooShort,
    BadMagic(u32),
    Truncated(usize),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::TooShort => write!(f, "file too short to be a pcap"),
            Error::BadMagic(m) => write!(f, "unknown magic {m:#010x} (pcapng is not supported, convert with `editcap -F pcap`)"),
            Error::Truncated(at) => write!(f, "truncated record at offset {at}"),
        }
    }
}

impl<'a> Capture<'a> {
    pub fn open(buf: &'a [u8]) -> Result<Self, Error> {
        if buf.len() < 24 {
            return Err(Error::TooShort);
        }
        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let (le, nanos) = match magic {
            0xa1b2c3d4 => (true, false),
            0xd4c3b2a1 => (false, false),
            0xa1b23c4d => (true, true),
            0x4d3cb2a1 => (false, true),
            m => return Err(Error::BadMagic(m)),
        };
        let mut c = Capture { buf, pos: 24, le, nanos, linktype: 0 };
        c.linktype = c.u32(20);
        Ok(c)
    }

    fn u32(&self, o: usize) -> u32 {
        let b: [u8; 4] = self.buf[o..o + 4].try_into().unwrap();
        if self.le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }
    }

    pub fn next_record(&mut self) -> Option<Result<Record<'a>, Error>> {
        if self.pos == self.buf.len() {
            return None;
        }
        if self.pos + 16 > self.buf.len() {
            return Some(Err(Error::Truncated(self.pos)));
        }
        let sec = self.u32(self.pos) as f64;
        let frac = self.u32(self.pos + 4) as f64;
        let incl = self.u32(self.pos + 8) as usize;
        let orig_len = self.u32(self.pos + 12);
        let start = self.pos + 16;
        if start + incl > self.buf.len() {
            return Some(Err(Error::Truncated(self.pos)));
        }
        self.pos = start + incl;
        let ts = sec + frac / if self.nanos { 1e9 } else { 1e6 };
        Some(Ok(Record { ts, orig_len, data: &self.buf[start..start + incl] }))
    }
}
