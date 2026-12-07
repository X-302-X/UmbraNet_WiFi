#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn active_open_reports_its_own_error_instead_of_a_blocking_guard() {
    use umbranet_dpi::capture::windivert::DivertChannel;

    // Предохранитель больше не блокирует запуск: открытие доходит до проверки
    // фильтра и DLL и падает с осмысленной ошибкой, а не «временно отключён».
    let error =
        match DivertChannel::open(std::path::Path::new("missing/WinDivert.dll"), "bad\0filter") {
            Ok(_) => panic!("открытие с несуществующей DLL не должно удаваться"),
            Err(error) => error,
        };
    assert!(
        !error.to_string().contains("временно отключён"),
        "guard не должен блокировать: {error}"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn missing_library_fails_without_opening_driver() {
    use umbranet_dpi::{
        capture::{windivert::Sniffer, CapturePlan},
        catalog::Catalog,
        selection::Selection,
        strategy::Strategy,
    };
    let catalog = Catalog::from_json(include_str!("../services.json")).unwrap();
    let strategy =
        Strategy::from_json(include_str!("../../../strtegs_Uz/pass-through.json")).unwrap();
    let mut selection = Selection::default();
    selection.add_domain("example.com").unwrap();
    let plan =
        CapturePlan::from_snapshot(&selection.snapshot(&catalog, &strategy).unwrap()).unwrap();
    let path = std::env::temp_dir()
        .join(format!("missing-windivert-{}", std::process::id()))
        .join("WinDivert.dll");
    assert!(Sniffer::open(&path, &plan).is_err());
}
