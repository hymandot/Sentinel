use std::io::{self, Read};

use thiserror::Error;

const MAX_BLOCK: usize = 16 * 1024 * 1024;
const MAX_FRAME: usize = 1024 * 1024;
const MAX_INTERFACES: usize = 1024;
const SECTION: [u8; 4] = [10, 13, 13, 10];

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("capture I/O: {0}")]
    Io(#[from] io::Error),
    #[error("invalid capture: {0}")]
    Invalid(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub struct Frame<'a> {
    pub time_ns: Option<u64>,
    pub link_type: u16,
    pub data: &'a [u8],
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, data: &[u8]) -> u16 {
        let bytes = [data[0], data[1]];
        match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        }
    }

    fn u32(self, data: &[u8]) -> u32 {
        let bytes = [data[0], data[1], data[2], data[3]];
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }

    fn i64(self, data: &[u8]) -> i64 {
        let bytes = [
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ];
        match self {
            Self::Little => i64::from_le_bytes(bytes),
            Self::Big => i64::from_be_bytes(bytes),
        }
    }
}

#[derive(Clone, Copy)]
struct Interface {
    link_type: u16,
    snaplen: usize,
    ticks_per_second: u128,
    offset_seconds: i64,
}

impl Interface {
    fn timestamp(self, ticks: u64) -> u64 {
        let relative = u128::from(ticks) * 1_000_000_000 / self.ticks_per_second;
        let absolute = relative as i128 + i128::from(self.offset_seconds) * 1_000_000_000;
        absolute.clamp(0, i128::from(u64::MAX)) as u64
    }
}

enum Format {
    Pcap(Interface),
    PcapNg(Vec<Interface>),
}

pub struct Capture<R> {
    reader: R,
    endian: Endian,
    format: Format,
    buffer: Vec<u8>,
}

fn read_record_start(reader: &mut impl Read, header: &mut [u8]) -> io::Result<bool> {
    loop {
        match reader.read(&mut header[..1]) {
            Ok(0) => return Ok(false),
            Ok(_) => {
                reader.read_exact(&mut header[1..])?;
                return Ok(true);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn aligned(size: usize) -> usize {
    (size + 3) & !3
}

impl<R: Read> Capture<R> {
    pub fn new(mut reader: R) -> Result<Self, CaptureError> {
        let mut magic = [0; 4];
        reader.read_exact(&mut magic)?;
        let (endian, ticks) = match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] => (Endian::Little, 1_000_000),
            [0xa1, 0xb2, 0xc3, 0xd4] => (Endian::Big, 1_000_000),
            [0x4d, 0x3c, 0xb2, 0xa1] => (Endian::Little, 1_000_000_000),
            [0xa1, 0xb2, 0x3c, 0x4d] => (Endian::Big, 1_000_000_000),
            SECTION => {
                let mut capture = Self {
                    reader,
                    endian: Endian::Little,
                    format: Format::PcapNg(Vec::new()),
                    buffer: Vec::new(),
                };
                let mut length = [0; 4];
                capture.reader.read_exact(&mut length)?;
                capture.section(length)?;
                return Ok(capture);
            }
            _ => return Err(CaptureError::Invalid("unknown file signature")),
        };
        let mut header = [0; 20];
        reader.read_exact(&mut header)?;
        if endian.u16(&header) != 2 || endian.u16(&header[2..]) != 4 {
            return Err(CaptureError::Invalid("unsupported PCAP version"));
        }
        let snaplen = endian.u32(&header[12..]) as usize;
        if snaplen == 0 {
            return Err(CaptureError::Invalid("zero PCAP snapshot length"));
        }
        let interface = Interface {
            link_type: endian.u16(match endian {
                Endian::Little => &header[16..],
                Endian::Big => &header[18..],
            }),
            snaplen,
            ticks_per_second: ticks,
            offset_seconds: 0,
        };
        Ok(Self {
            reader,
            endian,
            format: Format::Pcap(interface),
            buffer: Vec::new(),
        })
    }

    pub fn next_frame(&mut self) -> Result<Option<Frame<'_>>, CaptureError> {
        if let Format::Pcap(interface) = self.format {
            return self.pcap_frame(interface);
        }
        let (offset, captured, time_ns, link_type) = loop {
            let mut header = [0; 8];
            if !read_record_start(&mut self.reader, &mut header)? {
                return Ok(None);
            }
            let length = [header[4], header[5], header[6], header[7]];
            if header[..4] == SECTION {
                self.section(length)?;
                continue;
            }
            let block_type = self.endian.u32(&header);
            self.block(length, 8, 12)?;
            let body = &self.buffer[..self.buffer.len() - 4];
            let Format::PcapNg(interfaces) = &mut self.format else {
                unreachable!();
            };
            match block_type {
                1 => {
                    if interfaces.len() == MAX_INTERFACES {
                        return Err(CaptureError::Invalid("too many interfaces"));
                    }
                    interfaces.push(read_interface(self.endian, body)?);
                }
                2 | 6 => {
                    if body.len() < 20 {
                        return Err(CaptureError::Invalid("short packet block"));
                    }
                    let index = if block_type == 6 {
                        self.endian.u32(body)
                    } else {
                        u32::from(self.endian.u16(body))
                    };
                    let interface = *interfaces
                        .get(index as usize)
                        .ok_or(CaptureError::Invalid("unknown packet interface"))?;
                    let captured = self.endian.u32(&body[12..]) as usize;
                    let original = self.endian.u32(&body[16..]) as usize;
                    validate_size(interface, captured, original)?;
                    check_packet(body, 20, captured)?;
                    let high = u64::from(self.endian.u32(&body[4..]));
                    let low = u64::from(self.endian.u32(&body[8..]));
                    break (
                        20,
                        captured,
                        Some(interface.timestamp((high << 32) | low)),
                        interface.link_type,
                    );
                }
                3 => {
                    if body.len() < 4 {
                        return Err(CaptureError::Invalid("short simple packet block"));
                    }
                    let interface = *interfaces
                        .first()
                        .ok_or(CaptureError::Invalid("missing default interface"))?;
                    let original = self.endian.u32(body) as usize;
                    let captured = if interface.snaplen == 0 {
                        original
                    } else {
                        original.min(interface.snaplen)
                    };
                    validate_size(interface, captured, original)?;
                    if body.len() != 4 + aligned(captured) {
                        return Err(CaptureError::Invalid("invalid simple packet length"));
                    }
                    break (4, captured, None, interface.link_type);
                }
                _ => {}
            }
        };
        Ok(Some(Frame {
            time_ns,
            link_type,
            data: &self.buffer[offset..offset + captured],
        }))
    }

    fn pcap_frame(&mut self, interface: Interface) -> Result<Option<Frame<'_>>, CaptureError> {
        let mut header = [0; 16];
        if !read_record_start(&mut self.reader, &mut header)? {
            return Ok(None);
        }
        let seconds = u64::from(self.endian.u32(&header));
        let subsecond = u64::from(self.endian.u32(&header[4..]));
        if u128::from(subsecond) >= interface.ticks_per_second {
            return Err(CaptureError::Invalid("invalid PCAP subsecond timestamp"));
        }
        let captured = self.endian.u32(&header[8..]) as usize;
        let original = self.endian.u32(&header[12..]) as usize;
        validate_size(interface, captured, original)?;
        self.buffer.resize(captured, 0);
        self.reader.read_exact(&mut self.buffer)?;
        let ticks = seconds * interface.ticks_per_second as u64 + subsecond;
        Ok(Some(Frame {
            time_ns: Some(interface.timestamp(ticks)),
            link_type: interface.link_type,
            data: &self.buffer,
        }))
    }

    fn section(&mut self, length: [u8; 4]) -> Result<(), CaptureError> {
        let mut magic = [0; 4];
        self.reader.read_exact(&mut magic)?;
        self.endian = match magic {
            [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
            [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
            _ => return Err(CaptureError::Invalid("invalid section byte-order magic")),
        };
        self.block(length, 12, 28)?;
        if self.endian.u16(&self.buffer) != 1 {
            return Err(CaptureError::Invalid("unsupported PCAPNG major version"));
        }
        if let Format::PcapNg(interfaces) = &mut self.format {
            interfaces.clear();
        }
        Ok(())
    }

    fn block(
        &mut self,
        length: [u8; 4],
        prefix: usize,
        minimum: usize,
    ) -> Result<(), CaptureError> {
        let length = self.endian.u32(&length) as usize;
        if !(minimum..=MAX_BLOCK).contains(&length) || !length.is_multiple_of(4) {
            return Err(CaptureError::Invalid("invalid PCAPNG block length"));
        }
        self.buffer.resize(length - prefix, 0);
        self.reader.read_exact(&mut self.buffer)?;
        if self.endian.u32(&self.buffer[self.buffer.len() - 4..]) as usize != length {
            return Err(CaptureError::Invalid("PCAPNG block lengths disagree"));
        }
        Ok(())
    }
}

fn validate_size(
    interface: Interface,
    captured: usize,
    original: usize,
) -> Result<(), CaptureError> {
    if captured > MAX_FRAME
        || captured > original
        || (interface.snaplen != 0 && captured > interface.snaplen)
    {
        return Err(CaptureError::Invalid("invalid captured packet size"));
    }
    Ok(())
}

fn check_packet(body: &[u8], start: usize, size: usize) -> Result<(), CaptureError> {
    if body.len() < start + aligned(size) {
        return Err(CaptureError::Invalid("truncated packet data"));
    }
    Ok(())
}

fn read_interface(endian: Endian, body: &[u8]) -> Result<Interface, CaptureError> {
    if body.len() < 8 {
        return Err(CaptureError::Invalid("short interface description"));
    }
    let mut interface = Interface {
        link_type: endian.u16(body),
        snaplen: endian.u32(&body[4..]) as usize,
        ticks_per_second: 1_000_000,
        offset_seconds: 0,
    };
    let mut options = &body[8..];
    while !options.is_empty() {
        if options.len() < 4 {
            return Err(CaptureError::Invalid("short interface option"));
        }
        let code = endian.u16(options);
        let size = usize::from(endian.u16(&options[2..]));
        let tail = options
            .get(4..)
            .ok_or(CaptureError::Invalid("short interface option"))?;
        if tail.len() < aligned(size) {
            return Err(CaptureError::Invalid("truncated interface option"));
        }
        match (code, size) {
            (0, 0) => break,
            (9, 1) => {
                let base: u128 = if tail[0] & 0x80 == 0 { 10 } else { 2 };
                interface.ticks_per_second = base.saturating_pow(u32::from(tail[0] & 0x7f));
            }
            (14, 8) => interface.offset_seconds = endian.i64(tail),
            (0 | 9 | 14, _) => {
                return Err(CaptureError::Invalid("invalid interface option length"));
            }
            _ => {}
        }
        options = &tail[aligned(size)..];
    }
    Ok(interface)
}
