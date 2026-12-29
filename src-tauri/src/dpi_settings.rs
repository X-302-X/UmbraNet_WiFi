//! Настройки движка DPI, хранятся отдельно от интерфейса и WebView-кэша.
//! Пока это один переключатель: «Медленный режим YouTube» (wssize для потоков
//! на адреса, связанные с googlevideo.com). Файл: %APPDATA%/UmbraNet_WiFi/dpi-settings.json
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_BYTES: usize = 4 * 1024;

fn location() -> Result<PathBuf, String> {
    let base =
        std::env::var_os("APPDATA").ok_or("Не удалось определить папку настроек пользователя.")?;
    Ok(PathBuf::from(base)
        .join("UmbraNet_WiFi")
        .join("dpi-settings.json"))
}

/// Разбор файла: принимаем только объект с известными ключами-булевыми,
/// чтобы чужие данные не меняли поведение движка молча.
fn parse(text: &str) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    if text.len() > MAX_BYTES {
        return Err("Файл настроек DPI слишком большой. Он сохранён без изменений.".into());
    }
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|_| "Файл настроек DPI повреждён. Он сохранён без изменений.".to_string())?;
    let object = value
        .as_object()
        .ok_or("Файл настроек DPI имеет неверный формат. Он сохранён без изменений.")?;
    for (key, value) in object {
        if key != "slow_youtube" {
            return Err(format!(
                "Неизвестный ключ настроек DPI: {key}. Файл сохранён без изменений."
            ));
        }
        if !value.is_boolean() {
            return Err(format!(
                "Настройка DPI {key} должна быть булевой. Файл сохранён без изменений."
            ));
        }
    }
    Ok(object.clone())
}

fn read(path: &Path) -> Result<Option<serde_json::Value>, String> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Не удалось прочитать настройки DPI: {error}")),
    };
    if !metadata.is_file() || metadata.len() > MAX_BYTES as u64 {
        return Err(
            "Файл настроек DPI недоступен или слишком большой. Он сохранён без изменений.".into(),
        );
    }
    let text =
        fs::read_to_string(path).map_err(|e| format!("Не удалось прочитать настройки DPI: {e}"))?;
    Ok(Some(serde_json::Value::Object(parse(&text)?)))
}

fn slow_youtube_from(value: &serde_json::Value) -> bool {
    value
        .get("slow_youtube")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn write(path: &Path, settings: &serde_json::Value) -> Result<(), String> {
    // Не заменяем повреждённый файл: пользователь может восстановить его вручную.
    let _ = read(path)?;
    let text = serde_json::to_string(settings)
        .map_err(|_| "Не удалось сериализовать настройки DPI.".to_string())?;
    let parent = path
        .parent()
        .ok_or("Не удалось определить папку настроек.")?;
    fs::create_dir_all(parent).map_err(|e| format!("Не удалось создать папку настроек: {e}"))?;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..20 {
        let temp = parent.join(format!(
            ".dpi-settings-{}-{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("Не удалось сохранить настройки DPI: {error}")),
        };
        let result = file
            .write_all(text.as_bytes())
            .and_then(|_| file.sync_all());
        drop(file);
        let result = result.and_then(|_| fs::rename(&temp, path));
        if let Err(error) = result {
            let _ = fs::remove_file(&temp);
            return Err(format!("Не удалось сохранить настройки DPI: {error}"));
        }
        return Ok(());
    }
    Err("Не удалось подготовить временный файл настроек.".into())
}

/// Читает переключатель «Медленный режим YouTube». Ошибка чтения трактуется
/// как «выключено»: повреждённый файл не должен менять поведение движка.
pub(crate) fn slow_youtube_enabled() -> bool {
    match location().and_then(|path| read(&path)) {
        Ok(Some(value)) => slow_youtube_from(&value),
        _ => false,
    }
}

#[tauri::command]
pub fn dpi_slow_youtube_get() -> Result<bool, String> {
    match location().and_then(|path| read(&path)) {
        Ok(Some(value)) => Ok(slow_youtube_from(&value)),
        Ok(None) => Ok(false),
        Err(error) => Err(error),
    }
}

#[tauri::command]
pub fn dpi_slow_youtube_set(enabled: bool) -> Result<(), String> {
    let path = location()?;
    let next = match read(&path)? {
        Some(mut value) => {
            value["slow_youtube"] = serde_json::Value::Bool(enabled);
            value
        }
        None => serde_json::json!({ "slow_youtube": enabled }),
    };
    write(&path, &next)
}
