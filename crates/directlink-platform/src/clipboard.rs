//! A live X11 handle retains ownership of the clipboard selection until expiry.
#[cfg(not(target_os = "macos"))]
use anyhow::anyhow;
use anyhow::Result;
use zeroize::Zeroizing;

pub const LIFETIME: std::time::Duration = std::time::Duration::from_secs(30);
pub struct InviteClipboard {
    value: Zeroizing<String>,
    written: std::time::Instant,
    #[cfg(target_os = "linux")]
    clipboard: arboard::Clipboard,
    #[cfg(target_os = "macos")]
    change_count: isize,
}
impl InviteClipboard {
    pub fn copy(value: Zeroizing<String>) -> Result<Self> {
        let text = value.as_str();
        #[cfg(target_os = "linux")]
        {
            use arboard::SetExtLinux;
            let mut clipboard =
                arboard::Clipboard::new().map_err(|_| anyhow!("无法打开系统剪贴板"))?;
            clipboard
                .set()
                .exclude_from_history()
                .text(text)
                .map_err(|_| anyhow!("无法写入临时配对码"))?;
            Ok(Self {
                value,
                written: std::time::Instant::now(),
                clipboard,
            })
        }
        #[cfg(target_os = "macos")]
        {
            Ok(Self {
                change_count: mac_copy(text)?,
                value,
                written: std::time::Instant::now(),
            })
        }
        #[cfg(windows)]
        {
            use clipboard_win::{raw, register_format, Clipboard};
            let _lock = Clipboard::new_attempts(10).map_err(|_| anyhow!("剪贴板正忙"))?;
            let format = register_format("ExcludeClipboardContentFromMonitorProcessing")
                .ok_or_else(|| anyhow!("无法标记临时内容"))?;
            clipboard_win::empty().map_err(|_| anyhow!("无法更新剪贴板"))?;
            raw::set_without_clear(format.get(), &0u32.to_ne_bytes())
                .map_err(|_| anyhow!("无法排除剪贴板历史"))?;
            raw::set_string_with(text, clipboard_win::options::NoClear)
                .map_err(|_| anyhow!("无法复制配对码"))?;
            Ok(Self {
                value,
                written: std::time::Instant::now(),
            })
        }
    }
    pub fn expire(&mut self, force: bool) -> Result<bool> {
        if !force && self.written.elapsed() < LIFETIME {
            return Ok(false);
        }
        let expected = self.value.as_str();
        #[cfg(windows)]
        {
            use clipboard_win::{formats, Clipboard};
            let _lock = Clipboard::new_attempts(10).map_err(|_| anyhow!("剪贴板正忙"))?;
            if clipboard_win::is_format_avail(formats::CF_UNICODETEXT) {
                let current: Zeroizing<String> = Zeroizing::new(
                    clipboard_win::get(formats::Unicode).map_err(|_| anyhow!("无法读取剪贴板"))?,
                );
                if current.as_str() == expected {
                    clipboard_win::empty().map_err(|_| anyhow!("无法清理剪贴板"))?;
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            use objc2_app_kit::NSPasteboard;
            use objc2_foundation::NSString;
            let board = NSPasteboard::generalPasteboard();
            if board.changeCount() == self.change_count
                && board
                    .stringForType(&NSString::from_str("public.utf8-plain-text"))
                    .is_some_and(|s| Zeroizing::new(s.to_string()).as_str() == expected)
                && board.changeCount() == self.change_count
            {
                board.clearContents();
            }
        }
        #[cfg(target_os = "linux")]
        {
            match self.clipboard.get_text().map(Zeroizing::new) {
                Ok(s) if s.as_str() == expected => self
                    .clipboard
                    .clear()
                    .map_err(|_| anyhow!("无法清理剪贴板"))?,
                Ok(_) | Err(arboard::Error::ContentNotAvailable) => (),
                Err(_) => return Err(anyhow!("剪贴板暂时不可用")),
            }
        }
        Ok(true)
    }
}
#[cfg(target_os = "macos")]
fn mac_copy(text: &str) -> Result<isize> {
    use objc2::runtime::ProtocolObject;
    use objc2_app_kit::{NSPasteboard, NSPasteboardItem, NSPasteboardWriting};
    use objc2_foundation::{NSArray, NSString};
    let item = NSPasteboardItem::new();
    for (kind, value) in [
        ("org.nspasteboard.ConcealedType", ""),
        ("org.nspasteboard.TransientType", ""),
        ("public.utf8-plain-text", text),
    ] {
        anyhow::ensure!(
            item.setString_forType(&NSString::from_str(value), &NSString::from_str(kind)),
            "pasteboard type unavailable"
        );
    }
    let objects =
        NSArray::from_retained_slice(&[ProtocolObject::<dyn NSPasteboardWriting>::from_retained(
            item,
        )]);
    let board = NSPasteboard::generalPasteboard();
    board.clearContents();
    anyhow::ensure!(board.writeObjects(&objects), "pasteboard write failed");
    Ok(board.changeCount())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    #[ignore = "uses a private Xvfb clipboard"]
    fn private_display_expiry_preserves_replacement() {
        assert_eq!(
            std::env::var("DIRECTLINK_TEST_DISPLAY").ok(),
            Some("private".into())
        );
        let mut inspect = arboard::Clipboard::new().unwrap();
        let value = uuid::Uuid::new_v4().to_string();
        let mut copied = InviteClipboard::copy(Zeroizing::new(value.clone())).unwrap();
        assert!(inspect.get_text().unwrap() == value);
        assert!(!copied.expire(false).unwrap());
        std::thread::sleep(LIFETIME);
        assert!(copied.expire(false).unwrap());
        assert!(inspect.get_text().ok().as_deref() != Some(value.as_str()));
        let mut copied = InviteClipboard::copy(Zeroizing::new(value)).unwrap();
        inspect.set_text("replacement").unwrap();
        assert!(copied.expire(true).unwrap());
        assert_eq!(inspect.get_text().unwrap(), "replacement");
    }
}
