//! Terminal lifecycle: alternate-screen + raw-mode setup and teardown,
//! buffered synchronized-update backend, plus the `Terminal` type alias
//! the rest of the crate uses.

use std::io::{self, BufWriter, Write};

use anyhow::Result;
use crossterm::cursor;
use crossterm::queue;
use crossterm::terminal::{BeginSynchronizedUpdate, EndSynchronizedUpdate};
use ratatui::Terminal as RatatuiTerminal;
use ratatui::backend::{Backend, ClearType, CrosstermBackend, WindowSize};
use ratatui::buffer::Cell;
use ratatui::layout::{Position, Size};

pub type Terminal<B> = RatatuiTerminal<B>;

/// Buffer capacity for terminal frames so typical updates land in a single
/// `write(2)` syscall rather than splitting across Rust stdout's 1 KiB line
/// buffer (full redraws exceeding 64 KiB may still flush in multiple writes).
const FRAME_BUFFER_BYTES: usize = 64 * 1024;

/// Whether the terminal accepts ANSI escape sequences for DEC Mode 2026
/// synchronized updates. Always true on Unix; on Windows, legacy Console Host
/// falls back to WinAPI for cursor/color commands while printing raw ANSI
/// sequences literally, so gate Mode 2026 on Crossterm's ANSI check.
fn supports_synchronized_updates() -> bool {
    #[cfg(windows)]
    {
        crossterm::ansi_support::supports_ansi()
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Buffered [`CrosstermBackend`] wrapper that brackets non-empty frame diffs
/// with DEC Mode 2026 synchronized updates (`BeginSynchronizedUpdate` /
/// `EndSynchronizedUpdate`) when the terminal supports ANSI escape sequences.
/// Terminals that support Mode 2026 composite the frame atomically (no
/// mid-frame tearing); ANSI-capable terminals that do not silently ignore the
/// private mode sequence, and legacy Windows consoles skip the markers
/// entirely. Empty diffs emit zero bytes.
pub struct SynchronizedBackend<W: Write> {
    inner: CrosstermBackend<BufWriter<W>>,
    sync_supported: bool,
    sync_active: bool,
    cursor_hidden: bool,
}

impl<W: Write> SynchronizedBackend<W> {
    pub fn new(writer: W) -> Self {
        Self::with_synchronized_updates(writer, supports_synchronized_updates())
    }

    fn with_synchronized_updates(writer: W, sync_supported: bool) -> Self {
        Self {
            inner: CrosstermBackend::new(BufWriter::with_capacity(FRAME_BUFFER_BYTES, writer)),
            sync_supported,
            sync_active: false,
            cursor_hidden: false,
        }
    }
}

impl<W: Write> Backend for SynchronizedBackend<W> {
    type Error = io::Error;

    fn draw<'a, I>(&mut self, mut content: I) -> io::Result<()>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        let Some(first) = content.next() else {
            return Ok(());
        };
        if self.sync_supported && !self.sync_active {
            queue!(self.inner, BeginSynchronizedUpdate)?;
            self.sync_active = true;
        }
        self.inner.draw(std::iter::once(first).chain(content))
    }

    fn append_lines(&mut self, n: u16) -> io::Result<()> {
        self.inner.append_lines(n)
    }

    fn hide_cursor(&mut self) -> io::Result<()> {
        if self.cursor_hidden {
            return Ok(());
        }
        self.cursor_hidden = true;
        if self.sync_active {
            queue!(self.inner, cursor::Hide)
        } else {
            self.inner.hide_cursor()
        }
    }

    fn show_cursor(&mut self) -> io::Result<()> {
        self.cursor_hidden = false;
        if self.sync_active {
            queue!(self.inner, cursor::Show)
        } else {
            self.inner.show_cursor()
        }
    }

    fn get_cursor_position(&mut self) -> io::Result<Position> {
        self.inner.get_cursor_position()
    }

    fn set_cursor_position<P: Into<Position>>(&mut self, position: P) -> io::Result<()> {
        if self.sync_active {
            let pos = position.into();
            queue!(self.inner, cursor::MoveTo(pos.x, pos.y))
        } else {
            self.inner.set_cursor_position(position)
        }
    }

    fn clear(&mut self) -> io::Result<()> {
        self.inner.clear()
    }

    fn clear_region(&mut self, clear_type: ClearType) -> io::Result<()> {
        self.inner.clear_region(clear_type)
    }

    fn size(&self) -> io::Result<Size> {
        self.inner.size()
    }

    fn window_size(&mut self) -> io::Result<WindowSize> {
        self.inner.window_size()
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.sync_active {
            self.sync_active = false;
            queue!(self.inner, EndSynchronizedUpdate)?;
        }
        Backend::flush(&mut self.inner)
    }
}

/// Set up the terminal for the TUI application.
///
/// Also installs a panic hook (chained ahead of the previous one) that
/// restores the terminal before the panic message is printed. Without
/// it, a panic anywhere in the app leaves the terminal in raw mode on
/// the alternate screen with mouse capture on: a garbled shell that
/// needs `tput reset`. `ratatui::init()` installs an equivalent hook,
/// but it does not enable mouse capture, which rustnet relies on for
/// its clickable hit-test regions, so we keep the manual setup and add
/// the hook ourselves.
pub fn setup_terminal<B: ratatui::backend::Backend>(backend: B) -> Result<Terminal<B>>
where
    <B as ratatui::backend::Backend>::Error: Send + Sync + 'static,
{
    crossterm::terminal::enable_raw_mode()?;
    crossterm::execute!(
        std::io::stdout(),
        crossterm::terminal::EnterAlternateScreen,
        crossterm::event::EnableMouseCapture
    )?;
    install_panic_hook();
    let mut terminal = RatatuiTerminal::new(backend)?;
    // Clear via the backend, not `Terminal::clear()`: since ratatui 0.30 the
    // latter queries the cursor position (ESC[6n) and errors out after a 2s
    // timeout on terminals that never reply (e.g. the FreeBSD vt console),
    // aborting startup. The backend clear is a plain clear-screen write. It
    // also runs after entering the alternate screen, so the user's primary
    // screen is left untouched.
    terminal.backend_mut().clear()?;
    terminal.hide_cursor()?;
    Ok(terminal)
}

/// Restore the terminal to its original state
pub fn restore_terminal<B: ratatui::backend::Backend>(terminal: &mut Terminal<B>) -> Result<()>
where
    <B as ratatui::backend::Backend>::Error: Send + Sync + 'static,
{
    restore_terminal_raw()?;
    terminal.show_cursor()?;
    Ok(())
}

/// Crossterm-level teardown that needs no `Terminal` handle: disable raw
/// mode, leave the alternate screen, disable mouse capture, and show the
/// cursor. Shared by the normal teardown path and the panic hook (which
/// cannot borrow the `Terminal`). Best-effort: errors are ignored when
/// called from the panic hook since we are already unwinding.
fn restore_terminal_raw() -> Result<()> {
    crossterm::terminal::disable_raw_mode()?;
    if supports_synchronized_updates() {
        crossterm::execute!(
            std::io::stdout(),
            EndSynchronizedUpdate,
            crossterm::terminal::LeaveAlternateScreen,
            crossterm::event::DisableMouseCapture,
            crossterm::cursor::Show
        )?;
    } else {
        crossterm::execute!(
            std::io::stdout(),
            crossterm::terminal::LeaveAlternateScreen,
            crossterm::event::DisableMouseCapture,
            crossterm::cursor::Show
        )?;
    }
    Ok(())
}

/// Chain a panic hook ahead of the existing one that restores the
/// terminal first, so the panic message lands on a usable screen.
fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Best-effort: we are already panicking, so ignore restore errors.
        let _ = restore_terminal_raw();
        previous(info);
    }));
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn empty_diff_writes_nothing() {
        let buf = SharedBuf::default();
        let mut backend = SynchronizedBackend::new(buf.clone());
        backend.draw(std::iter::empty()).unwrap();
        backend.flush().unwrap();
        assert!(buf.0.lock().unwrap().is_empty());
    }

    #[test]
    fn non_empty_diff_is_bracketed_by_synchronized_update() {
        let buf = SharedBuf::default();
        let mut backend = SynchronizedBackend::with_synchronized_updates(buf.clone(), true);
        let cell = Cell::new("⣿");
        backend.draw(std::iter::once((0, 0, &cell))).unwrap();
        backend.hide_cursor().unwrap();
        // Buffered until flush() so the whole frame and cursor hide land atomically.
        assert!(buf.0.lock().unwrap().is_empty());
        backend.flush().unwrap();
        let output = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(output.starts_with("\x1b[?2026h"), "{output:?}");
        assert!(output.ends_with("\x1b[?2026l"), "{output:?}");
        assert!(output.contains("⣿"), "{output:?}");

        // Subsequent empty-diff frames while the cursor is already hidden write nothing.
        buf.0.lock().unwrap().clear();
        backend.draw(std::iter::empty()).unwrap();
        backend.hide_cursor().unwrap();
        backend.flush().unwrap();
        assert!(buf.0.lock().unwrap().is_empty());
    }

    #[test]
    fn synchronized_markers_are_omitted_without_ansi_support() {
        let buf = SharedBuf::default();
        let mut backend = SynchronizedBackend::with_synchronized_updates(buf.clone(), false);
        let cell = Cell::new("⣿");
        backend.draw(std::iter::once((0, 0, &cell))).unwrap();
        backend.flush().unwrap();
        let output = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(!output.contains("\x1b[?2026h"), "{output:?}");
        assert!(!output.contains("\x1b[?2026l"), "{output:?}");
        assert!(output.contains("⣿"), "{output:?}");
    }
}
