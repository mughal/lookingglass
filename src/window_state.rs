//! Remembering where the window was, without ever restoring it off-screen.
//!
//! The geometry is kept next to the audit database as a small JSON file. On
//! startup it is only reused if it still fits the monitor's work area — plug a
//! laptop out of a big monitor and a remembered position would otherwise put
//! the window somewhere you cannot reach.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy)]
pub struct Geometry {
    /// Outer position: where the window frame's top-left sits, in points.
    pub x: f32,
    pub y: f32,
    /// Inner size, in points.
    pub w: f32,
    pub h: f32,
    pub maximized: bool,
}

/// Roughly the height a title bar adds above the inner area.
const TITLE_BAR: f32 = 40.0;
const MIN_W: f32 = 720.0;
const MIN_H: f32 = 480.0;

pub fn path_for(db_path: &Path) -> PathBuf {
    db_path.with_file_name("window.json")
}

pub fn load(path: &Path) -> Option<Geometry> {
    let text = std::fs::read_to_string(path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let num = |k: &str| v.get(k).and_then(|n| n.as_f64()).map(|n| n as f32);
    Some(Geometry {
        x: num("x")?,
        y: num("y")?,
        w: num("w")?,
        h: num("h")?,
        maximized: v.get("maximized").and_then(|b| b.as_bool()).unwrap_or(false),
    })
}

pub fn save(path: &Path, g: Geometry) {
    let json = serde_json::json!({
        "x": g.x,
        "y": g.y,
        "w": g.w,
        "h": g.h,
        "maximized": g.maximized,
    });
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, serde_json::to_string_pretty(&json).unwrap_or_default());
}

/// The desktop area a window may occupy, in points: the screen minus the
/// taskbar. Returned as `(left, top, width, height)`.
#[cfg(windows)]
pub fn work_area() -> Option<(f32, f32, f32, f32)> {
    #[repr(C)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    unsafe extern "system" {
        fn SystemParametersInfoW(
            action: u32,
            uparam: u32,
            pvparam: *mut core::ffi::c_void,
            winini: u32,
        ) -> i32;
        fn GetDpiForSystem() -> u32;
    }
    const SPI_GETWORKAREA: u32 = 0x0030;

    let mut r = Rect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            (&mut r) as *mut Rect as *mut core::ffi::c_void,
            0,
        )
    };
    if ok == 0 {
        return None;
    }

    // The rect comes back in physical pixels; window sizes are in points.
    let dpi = unsafe { GetDpiForSystem() } as f32;
    let scale = if dpi > 0.0 { dpi / 96.0 } else { 1.0 };

    let w = (r.right - r.left) as f32 / scale;
    let h = (r.bottom - r.top) as f32 / scale;
    if w < 1.0 || h < 1.0 {
        return None;
    }
    Some((r.left as f32 / scale, r.top as f32 / scale, w, h))
}

#[cfg(not(windows))]
pub fn work_area() -> Option<(f32, f32, f32, f32)> {
    None
}

/// A window that fits the current screen with a margin around it, centred.
pub fn default_geometry() -> Geometry {
    let Some((left, top, w, h)) = work_area() else {
        // No idea how big the screen is: pick something small enough to be safe.
        return Geometry {
            x: 60.0,
            y: 60.0,
            w: 1000.0,
            h: 600.0,
            maximized: false,
        };
    };

    const MARGIN: f32 = 48.0;
    let width = (w - MARGIN).clamp(MIN_W.min(w), 1200.0);
    let height = (h - MARGIN - TITLE_BAR).clamp(MIN_H.min(h), 800.0);

    Geometry {
        x: left + (w - width) / 2.0,
        y: top + (h - height - TITLE_BAR) / 2.0,
        w: width,
        h: height,
        maximized: false,
    }
}

/// Is a remembered geometry still usable on the screen in front of us?
pub fn fits_on_screen(g: Geometry) -> bool {
    if g.w < MIN_W || g.h < MIN_H || !g.w.is_finite() || !g.h.is_finite() {
        return false;
    }
    let Some((left, top, w, h)) = work_area() else {
        return false;
    };

    // A window manager may place a window a few points over the edge; allow
    // that, but nothing that would leave the title bar out of reach.
    const SLACK: f32 = 16.0;
    g.x >= left - SLACK
        && g.y >= top - SLACK
        && g.x + g.w <= left + w + SLACK
        && g.y + g.h + TITLE_BAR <= top + h + SLACK
}

/// What to open with: the remembered geometry when it still fits, else a
/// freshly computed one.
pub fn startup_geometry(path: &Path) -> Geometry {
    match load(path) {
        Some(g) if g.maximized => g,
        Some(g) if fits_on_screen(g) => g,
        _ => default_geometry(),
    }
}
