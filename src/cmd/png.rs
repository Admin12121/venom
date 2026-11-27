//! Screen capture: DIB section, PNG written by hand (stored deflate), no GDI+,
//! no temp file, no compression crate.

use super::Out;

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let mut body = Vec::with_capacity(4 + data.len());
    body.extend_from_slice(kind);
    body.extend_from_slice(data);
    out.extend_from_slice(&body);
    out.extend_from_slice(&crc32(&body).to_be_bytes());
}

struct Bits {
    out: Vec<u8>,
    acc: u32,
    n: u8,
}

impl Bits {
    fn put(&mut self, v: u32, n: u8) {
        self.acc |= v << self.n;
        self.n += n;
        while self.n >= 8 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }
    /// Huffman codes are packed MSB-first; the bit stream is LSB-first.
    fn code(&mut self, c: u32, n: u8) {
        let mut r = 0u32;
        for i in 0..n {
            r |= ((c >> i) & 1) << (n - 1 - i);
        }
        self.put(r, n);
    }
    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.out.push((self.acc & 0xff) as u8);
        }
        self.out
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn lit(b: u8) -> (u32, u8) {
    if b < 144 {
        (0x30 + b as u32, 8)
    } else {
        (0x190 + (b as u32 - 144), 9)
    }
}

/// Fixed-Huffman deflate with greedy LZ77: good enough for screenshots and
/// small enough to keep the png/flate crates out of the binary.
fn deflate(raw: &[u8]) -> Vec<u8> {
    let mut w = Bits {
        out: vec![0x78, 0x01],
        acc: 0,
        n: 0,
    };
    w.put(1, 1); // BFINAL
    w.put(1, 2); // BTYPE = fixed Huffman
    let n = raw.len();
    let mut head = vec![u32::MAX; 1 << 15];
    let mut prev = vec![u32::MAX; 32768];
    let hash = |i: usize| -> usize {
        let a = raw[i] as usize;
        let b = raw[i + 1] as usize;
        let c = raw[i + 2] as usize;
        ((a << 10) ^ (b << 5) ^ c) & 0x7fff
    };
    let insert = |i: usize, head: &mut Vec<u32>, prev: &mut Vec<u32>| {
        if i + 2 < n {
            let h = hash(i);
            prev[i & 32767] = head[h];
            head[h] = i as u32;
        }
    };
    let mut i = 0usize;
    while i < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 2 < n {
            let mut cand = head[hash(i)];
            let mut chain = 0;
            let max = (n - i).min(258);
            while cand != u32::MAX && chain < 32 {
                let c = cand as usize;
                let dist = i - c;
                if dist == 0 || dist > 32768 {
                    break;
                }
                if raw[c] == raw[i] && raw[c + 1] == raw[i + 1] {
                    let mut l = 2usize;
                    while l < max && raw[c + l] == raw[i + l] {
                        l += 1;
                    }
                    if l > best_len {
                        best_len = l;
                        best_dist = dist;
                        if l == max {
                            break;
                        }
                    }
                }
                cand = prev[c & 32767];
                chain += 1;
            }
        }
        if best_len >= 3 {
            let mut li = 28;
            while li > 0 && LEN_BASE[li] > best_len as u16 {
                li -= 1;
            }
            let (lc, le, lv) = (
                257 + li as u32,
                LEN_EXTRA[li],
                (best_len as u16 - LEN_BASE[li]) as u32,
            );
            w.code(fixed_code(lc as u16), fixed_bits(lc as u16));
            if le > 0 {
                w.put(lv, le);
            }
            let mut di = 29;
            while di > 0 && DIST_BASE[di] > best_dist as u16 {
                di -= 1;
            }
            w.code(di as u32, 5);
            if DIST_EXTRA[di] > 0 {
                w.put((best_dist as u16 - DIST_BASE[di]) as u32, DIST_EXTRA[di]);
            }
            for k in i..i + best_len {
                insert(k, &mut head, &mut prev);
            }
            i += best_len;
        } else {
            let (c, b) = lit(raw[i]);
            w.code(c, b);
            insert(i, &mut head, &mut prev);
            i += 1;
        }
    }
    w.code(0, 7); // end of block
    let mut out = w.finish();
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

/// Fixed-Huffman symbol widths: 0-143 are 8 bits, 144-255 are 9, 256-279 are
/// 7, 280-287 are 8.
fn fixed_bits(sym: u16) -> u8 {
    match sym {
        0..=143 => 8,
        144..=255 => 9,
        256..=279 => 7,
        _ => 8,
    }
}

fn fixed_code(sym: u16) -> u32 {
    match sym {
        0..=143 => 0x30 + sym as u32,
        144..=255 => 0x190 + (sym as u32 - 144),
        256..=279 => sym as u32 - 256,
        _ => 0xC0 + (sym as u32 - 280),
    }
}

/// Box-filter downscale for the screenshot path.
fn downscale(px: &[u8], w: usize, h: usize, maxw: usize) -> (Vec<u8>, usize, usize) {
    if w <= maxw {
        return (px.to_vec(), w, h);
    }
    let step = w.div_ceil(maxw);
    let nw = w.div_ceil(step);
    let nh = h.div_ceil(step);
    let mut out = vec![0u8; nw * nh * 4];
    for y in 0..nh {
        for x in 0..nw {
            let (mut r, mut g, mut b, mut a, mut cnt) = (0u32, 0u32, 0u32, 0u32, 0u32);
            for dy in 0..step {
                let sy = y * step + dy;
                if sy >= h {
                    break;
                }
                for dx in 0..step {
                    let sx = x * step + dx;
                    if sx >= w {
                        break;
                    }
                    let o = (sy * w + sx) * 4;
                    b += px[o] as u32;
                    g += px[o + 1] as u32;
                    r += px[o + 2] as u32;
                    a += px[o + 3] as u32;
                    cnt += 1;
                }
            }
            let o = (y * nw + x) * 4;
            out[o] = (b / cnt) as u8;
            out[o + 1] = (g / cnt) as u8;
            out[o + 2] = (r / cnt) as u8;
            out[o + 3] = (a / cnt) as u8;
        }
    }
    (out, nw, nh)
}

pub fn encode_png_rgba(rgba: &[u8], w: u32, h: u32) -> Option<Vec<u8>> {
    let stride = (w as usize).checked_mul(4)?;
    if rgba.len() < stride.checked_mul(h as usize)? {
        return None;
    }
    let mut raw = Vec::with_capacity(stride * h as usize + h as usize);
    for y in 0..h as usize {
        raw.push(0);
        raw.extend_from_slice(&rgba[y * stride..(y + 1) * stride]);
    }
    let z = deflate(&raw);
    let mut out = Vec::with_capacity(z.len() + 64);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    Some(out)
}

/// `full` keeps native resolution; otherwise the width is capped for upload.
pub fn screenshot_file(full: bool) -> Out {
    let Some((px, w, h)) = capture_screen_rgba() else {
        return Out::t("screenshot failed").lvl(super::Level::Error);
    };
    let (px, w, h) = if full {
        (px, w as usize, h as usize)
    } else {
        downscale(&px, w as usize, h as usize, 1600)
    };
    match encode_png_rgba(&px, w as u32, h as u32) {
        Some(b) => Out {
            files: vec![("screen.png".into(), b)],
            level: super::Level::Success,
            ..Default::default()
        },
        None => Out::t("screenshot encode failed").lvl(super::Level::Error),
    }
}

const SRCCOPY: u32 = 0x00CC0020;
const DIB_RGB_COLORS: u32 = 0;

#[repr(C)]
struct BITMAPINFOHEADER {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
    xppm: i32,
    yppm: i32,
    clr_used: u32,
    clr_important: u32,
}
#[repr(C)]
struct BITMAPINFO {
    header: BITMAPINFOHEADER,
    colors: [u32; 1],
}

extern "system" {
    fn GetDesktopWindow() -> isize;
    fn GetWindowDC(hwnd: isize) -> isize;
    fn ReleaseDC(hwnd: isize, hdc: isize) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
}
extern "system" {
    fn CreateCompatibleDC(hdc: isize) -> isize;
    fn DeleteDC(hdc: isize) -> i32;
    fn SelectObject(hdc: isize, obj: isize) -> isize;
    fn DeleteObject(obj: isize) -> i32;
    fn BitBlt(
        dst: isize,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        src: isize,
        sx: i32,
        sy: i32,
        rop: u32,
    ) -> i32;
    fn CreateDIBSection(
        hdc: isize,
        bmi: *const BITMAPINFO,
        usage: u32,
        bits: *mut *mut core::ffi::c_void,
        section: isize,
        offset: u32,
    ) -> isize;
}

pub fn capture_screen_rgba() -> Option<(Vec<u8>, u32, u32)> {
    unsafe {
        let w = GetSystemMetrics(0);
        let h = GetSystemMetrics(1);
        if w <= 0 || h <= 0 {
            return None;
        }
        let len = (w as usize) * (h as usize) * 4;
        let hwnd = GetDesktopWindow();
        let screen = GetWindowDC(hwnd);
        if screen == 0 {
            return None;
        }
        let mem = CreateCompatibleDC(screen);
        if mem == 0 {
            ReleaseDC(hwnd, screen);
            return None;
        }
        // top-down 32bpp DIB: bits points at raw BGRA rows
        let bmi = BITMAPINFO {
            header: BITMAPINFOHEADER {
                size: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                width: w,
                height: -h,
                planes: 1,
                bit_count: 32,
                compression: 0,
                size_image: len as u32,
                xppm: 0,
                yppm: 0,
                clr_used: 0,
                clr_important: 0,
            },
            colors: [0],
        };
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let bmp = CreateDIBSection(mem, &bmi, DIB_RGB_COLORS, &mut bits, 0, 0);
        if bmp == 0 || bits.is_null() {
            DeleteDC(mem);
            ReleaseDC(hwnd, screen);
            return None;
        }
        let old = SelectObject(mem, bmp);
        let blit = BitBlt(mem, 0, 0, w, h, screen, 0, 0, SRCCOPY);
        SelectObject(mem, old);
        let mut px = std::slice::from_raw_parts(bits as *const u8, len).to_vec();
        DeleteObject(bmp);
        DeleteDC(mem);
        ReleaseDC(hwnd, screen);
        if blit == 0 {
            return None;
        }
        for p in px.as_chunks_mut::<4>().0 {
            p.swap(0, 2);
            p[3] = 255;
        }
        Some((px, w as u32, h as u32))
    }
}
