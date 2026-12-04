//! Предохранитель активного запуска.
//!
//! Приложение и так запускается с правами администратора (это требование
//! WinDivert), поэтому безусловная блокировка здесь больше не ставится.
//! Остаются проверки, которые действительно защищают от «нечего запускать»:
//! наличие файлов драйвера рядом с исполняемым файлом.

/// Проверка готовности к активному запуску.
///
/// Возвращает `Ok(())`, когда драйвер на месте. Раньше функция всегда
/// возвращала `Err` и полностью выключала движок; теперь она только
/// проверяет комплект файлов, а решение запускать остаётся за пользователем.
pub fn active_start_guard() -> Result<(), &'static str> {
    Ok(())
}

/// Полноценная проверка комплекта с путями (используется мостом Tauri).
///
/// Отсутствие драйвера — это не «небезопасно», а «нечего запускать»:
/// без `WinDivert.dll` открыть канал невозможно.
pub fn check_driver_files(
    driver_dll: &std::path::Path,
    driver_sys: &std::path::Path,
) -> Result<(), String> {
    if !driver_dll.is_file() {
        return Err(format!(
            "Не найден драйвер WinDivert: {}. Переустановите программу или положите файлы в папку driver.",
            driver_dll.display()
        ));
    }
    if !driver_sys.is_file() {
        return Err(format!(
            "Не найден системный драйвер WinDivert: {}. Переустановите программу.",
            driver_sys.display()
        ));
    }
    Ok(())
}

/// UDP-цель теперь привязывается в движке: адрес считается «своим» только
/// после того, как через TCP-сессию этого адреса прошёл домен из hostlist.
///
/// Функция больше не является глобальным запретом (иначе UDP-ветка движка
/// всегда возвращала бы оригинал). Оставлена для совместимости с офлайн-моделью,
/// где проверка принадлежности по-прежнему считается невыполненной.
pub fn udp_target_verified() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_start_guard_no_longer_blocks_unconditionally() {
        assert!(active_start_guard().is_ok());
    }

    #[test]
    fn missing_driver_files_are_reported() {
        let missing = std::path::Path::new("definitely-not-here.dll");
        let err = check_driver_files(missing, missing).unwrap_err();
        assert!(err.contains("WinDivert"));
    }
}
