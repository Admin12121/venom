// Camera capture: NV12/YUY2 only, negotiated explicitly, stride-aware,
// memory PNG, RAII cleanup. Unsupported native formats are reported as
// failures instead of being mis-decoded.
#[cfg(windows)]
use std::ptr;

#[cfg(windows)]
use windows::Win32::Media::MediaFoundation::*;
#[cfg(windows)]
use windows::Win32::System::Com::CoTaskMemFree;

#[cfg(windows)]
const NV12: u32 = 0x3231564E;
#[cfg(windows)]
const YUY2: u32 = 0x32595559;

#[cfg(windows)]
struct DevArray {
    ptr: *mut Option<IMFActivate>,
    count: u32,
}
#[cfg(windows)]
impl Drop for DevArray {
    fn drop(&mut self) {
        unsafe {
            if !self.ptr.is_null() {
                for dev in std::slice::from_raw_parts(self.ptr, self.count as usize) {
                    if let Some(d) = dev {
                        let _ = d.ShutdownObject();
                    }
                }
                CoTaskMemFree(Some(self.ptr.cast()));
            }
        }
    }
}

#[cfg(windows)]
struct SourceGuard(#[allow(dead_code)] IMFMediaSource);
#[cfg(windows)]
impl Drop for SourceGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = self.0.Shutdown();
        }
    }
}

/// BT.601 limited range (Y 16..235), the range cameras actually deliver.
#[cfg(windows)]
#[inline]
fn px(y: u8, u: i32, v: i32) -> [u8; 4] {
    let y = (y as i32 - 16) as f32 * 1.164;
    let (u, v) = (u as f32, v as f32);
    let r = y + 1.596 * v;
    let g = y - 0.391 * u - 0.813 * v;
    let b = y + 2.018 * u;
    [
        r.clamp(0., 255.) as u8,
        g.clamp(0., 255.) as u8,
        b.clamp(0., 255.) as u8,
        255,
    ]
}

#[cfg(windows)]
fn nv12_to_rgba(d: &[u8], w: usize, h: usize, stride: usize) -> Vec<u8> {
    let mut out = vec![0u8; w * h * 4];
    let uv = stride * h;
    for y in 0..h {
        for x in 0..w {
            let yi = y * stride + x;
            let ci = uv + (y / 2) * stride + (x / 2) * 2;
            if yi >= d.len() || ci + 1 >= d.len() {
                continue;
            }
            let u = d[ci] as i32 - 128;
            let v = d[ci + 1] as i32 - 128;
            out[(y * w + x) * 4..(y * w + x) * 4 + 4].copy_from_slice(&px(d[yi], u, v));
        }
    }
    out
}

#[cfg(windows)]
fn yuy2_to_rgba(d: &[u8], w: usize, h: usize, stride: usize) -> Vec<u8> {
    let mut out = vec![0u8; w * h * 4];
    for y in 0..h {
        for x in 0..w / 2 {
            let i = y * stride + x * 4;
            if i + 3 >= d.len() {
                break;
            }
            let u = d[i + 1] as i32 - 128;
            let v = d[i + 3] as i32 - 128;
            let a = (y * w + x * 2) * 4;
            out[a..a + 4].copy_from_slice(&px(d[i], u, v));
            out[a + 4..a + 8].copy_from_slice(&px(d[i + 2], u, v));
        }
    }
    out
}

#[cfg(windows)]
pub fn capture_camera_png() -> Option<Vec<u8>> {
    unsafe {
        if MFStartup(MF_VERSION, MFSTARTUP_LITE).is_err() {
            return None;
        }
        let r = capture_inner();
        let _ = MFShutdown();
        r
    }
}

#[cfg(windows)]
unsafe fn capture_inner() -> Option<Vec<u8>> {
    let mut attrs_opt: Option<IMFAttributes> = None;
    MFCreateAttributes(&mut attrs_opt, 1).ok()?;
    let attrs = attrs_opt?;
    attrs
        .SetGUID(
            &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE,
            &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID,
        )
        .ok()?;

    let mut pp: *mut Option<IMFActivate> = ptr::null_mut();
    let mut count = 0u32;
    MFEnumDeviceSources(&attrs, &mut pp, &mut count).ok()?;
    let _devices = DevArray { ptr: pp, count };
    if count == 0 || pp.is_null() {
        return None;
    }
    let source = SourceGuard((*pp).as_ref()?.ActivateObject().ok()?);

    let mut rattrs_opt: Option<IMFAttributes> = None;
    MFCreateAttributes(&mut rattrs_opt, 2).ok()?;
    let rattrs = rattrs_opt?;
    rattrs.SetUINT32(&MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS, 1).ok()?;
    rattrs.SetUINT32(&MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, 1).ok()?;

    let reader = MFCreateSourceReaderFromMediaSource(&source.0, Some(&rattrs)).ok()?;
    let stream = MF_SOURCE_READER_FIRST_VIDEO_STREAM.0 as u32;

    let cur = reader.GetCurrentMediaType(stream).ok()?;
    let fs = cur.GetUINT64(&MF_MT_FRAME_SIZE).ok()?;
    let width = (fs >> 32) as u32;
    let height = (fs & 0xFFFF_FFFF) as u32;
    if width == 0 || height == 0 {
        return None;
    }
    let mut subtype = cur.GetGUID(&MF_MT_SUBTYPE).ok()?.data1;
    let mut stride = cur.GetUINT32(&MF_MT_DEFAULT_STRIDE).unwrap_or(width).max(1) as usize;

    // Force NV12: most drivers default to MJPEG, which we do not decode.
    if subtype != NV12 {
        if let Ok(mt) = MFCreateMediaType() {
            let ok = mt.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12).is_ok()
                && mt.SetUINT64(&MF_MT_FRAME_SIZE, fs).is_ok()
                && mt
                    .SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
                    .is_ok()
                && reader.SetCurrentMediaType(stream, None, &mt).is_ok();
            if ok {
                subtype = NV12;
                if let Ok(nt) = reader.GetCurrentMediaType(stream) {
                    let s = nt.GetUINT32(&MF_MT_DEFAULT_STRIDE).unwrap_or(width).max(1) as usize;
                    let abs = (-(s as i32)).unsigned_abs() as usize;
                    stride = abs.max(width as usize);
                }
            }
        }
    }
    if subtype != NV12 && subtype != YUY2 {
        return None;
    }

    // Auto-exposure settles: keep the newest of up to 24 frames.
    let mut last: Option<IMFSample> = None;
    for i in 0..24 {
        let mut sample: Option<IMFSample> = None;
        let mut si = 0u32;
        let mut flags = 0u32;
        let mut ts = 0i64;
        reader
            .ReadSample(stream, 0, Some(&mut si), Some(&mut flags), Some(&mut ts), Some(&mut sample))
            .ok()?;
        if let Some(s) = sample {
            last = Some(s);
        }
        if i >= 8 && last.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
    }
    let sample = last?;

    let buffer = sample.ConvertToContiguousBuffer().ok()?;
    let mut data: *mut u8 = ptr::null_mut();
    let mut max_len = 0u32;
    let mut cur_len = 0u32;
    buffer
        .Lock(&mut data, Some(&mut max_len), Some(&mut cur_len))
        .ok()?;
    if data.is_null() {
        buffer.Unlock().ok()?;
        return None;
    }
    let frame = std::slice::from_raw_parts(data, cur_len as usize).to_vec();
    buffer.Unlock().ok()?;

    if frame.len() < stride * height as usize {
        return None;
    }
    let rgba = if subtype == NV12 {
        nv12_to_rgba(&frame, width as usize, height as usize, stride)
    } else {
        yuy2_to_rgba(&frame, width as usize, height as usize, stride)
    };
    crate::exec::encode_png_rgba(&rgba, width, height)
}

#[cfg(not(windows))]
pub fn capture_camera_png() -> Option<Vec<u8>> {
    None
}
