//! Switch the palette only for the frame being rendered. The startup
//! theme (including overrides) stays intact and can always be restored.
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::{cell::Cell, sync::OnceLock};

use super::{Theme, ThemePreset, ThemeSpec, detect_truecolor};

thread_local! {
    static FRAME: Cell<Option<&'static Theme>> = const {Cell::new(None)};
}
pub(super) fn current() -> Option<&'static Theme> {
    FRAME.get()
}

pub(in crate::ui) struct FramePalette(Option<&'static Theme>);
impl Drop for FramePalette {
    fn drop(&mut self) {
        FRAME.set(self.0);
    }
}

// Slot zero is the configured palette, followed by the built-in presets.
const SLOTS: usize = ThemePreset::ALL.len() + 1;

#[derive(Default)]
pub(in crate::ui) struct Picker {
    selected: usize,
    preview: Option<usize>,
}

impl Picker {
    pub(in crate::ui) fn handle(&mut self, key: KeyEvent) -> bool {
        if key.modifiers != KeyModifiers::NONE {
            return false;
        }
        match (self.preview, key.code) {
            (None, KeyCode::F(2)) => self.preview = Some((self.selected + 1) % SLOTS),
            (Some(i), KeyCode::Right | KeyCode::F(2)) => self.preview = Some((i + 1) % SLOTS),
            (Some(i), KeyCode::Left) => self.preview = Some((i + SLOTS - 1) % SLOTS),
            (Some(i), KeyCode::Enter) => {
                self.selected = i;
                self.preview = None;
            }
            (Some(_), KeyCode::Esc) => self.preview = None,
            _ => return false,
        }
        true
    }

    pub(in crate::ui) fn preview_name(&self) -> Option<&'static str> {
        self.preview.map(|i| {
            if i == 0 {
                "startup"
            } else {
                ThemePreset::ALL[i - 1].name()
            }
        })
    }

    pub(in crate::ui) fn for_frame(&self) -> FramePalette {
        static BUILTINS: OnceLock<[Theme; ThemePreset::ALL.len()]> = OnceLock::new();
        let slot = self.preview.unwrap_or(self.selected);
        let palette = slot.checked_sub(1).map(|i| {
            let presets = BUILTINS.get_or_init(|| {
                let truecolor = detect_truecolor();
                ThemePreset::ALL
                    .map(|preset| Theme::resolve(&ThemeSpec::builtin(preset), truecolor))
            });
            &presets[i]
        });
        FramePalette(FRAME.replace(palette))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cycles_both_ways_and_scopes_preview_to_frame() {
        let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
        let mut picker = Picker::default();
        assert!(!picker.handle(key(KeyCode::Right)));
        picker.handle(key(KeyCode::F(2)));
        picker.handle(key(KeyCode::Right));
        assert_eq!(picker.preview_name(), Some("vivid"));
        {
            let _guard = picker.for_frame();
            assert!(super::super::is_vivid());
        }
        assert!(current().is_none());
        picker.handle(key(KeyCode::Enter));
        assert_eq!(picker.preview_name(), None);
        picker.handle(key(KeyCode::F(2)));
        picker.handle(key(KeyCode::Esc));
        assert_eq!(picker.selected, 2);
        picker.handle(key(KeyCode::F(2)));
        for _ in 0..4 {
            picker.handle(key(KeyCode::Left));
        }
        assert_eq!(picker.preview_name(), Some("nord"));
        picker.handle(key(KeyCode::Right));
        assert_eq!(picker.preview_name(), Some("startup"));
        picker.handle(key(KeyCode::Enter));
        let _guard = picker.for_frame();
        assert!(current().is_none());
    }
}
