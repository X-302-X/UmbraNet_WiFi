//! Проверка результата отправки; не обеспечивает атомарность пачки пакетов.
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Останавливается при ошибке, частичной отправке или unwind callback.
/// При unwind неизвестно, был ли побочный эффект, и повтор не выполняется.
/// Уже отправленные пакеты нельзя откатить; сетевой fallback здесь не реализован.
/// Panic=abort, потеря процесса и доставка сетью этим не обрабатываются.
pub fn send_packets<F>(packets: &[Vec<u8>], mut send: F) -> io::Result<()>
where
    F: FnMut(&[u8]) -> io::Result<usize>,
{
    for packet in packets {
        let sent = match catch_unwind(AssertUnwindSafe(|| send(packet))) {
            Ok(result) => result?,
            Err(_) => {
                return Err(io::Error::other(
                    "Panic при отправке пакета; результат неизвестен, повтор не выполняется",
                ));
            }
        };
        if sent != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "WinDivert отправил не весь пакет",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sends_in_order_and_checks_lengths() {
        let packets = vec![vec![1, 2], vec![3, 4, 5]];
        let mut seen = Vec::new();
        send_packets(&packets, |p| {
            seen.push(p.to_vec());
            Ok(p.len())
        })
        .unwrap();
        assert_eq!(seen, packets);
    }
    #[test]
    fn callback_unwind_is_unknown_and_never_retried_at_any_position() {
        let packets = vec![vec![1], vec![2], vec![3]];
        for fail_at in 0..packets.len() {
            let mut calls = Vec::new();
            let error = send_packets(&packets, |packet| {
                calls.push(packet.to_vec());
                if calls.len() == fail_at + 1 {
                    panic!("test: callback may have had a side effect");
                }
                Ok(packet.len())
            })
            .unwrap_err();
            assert!(error.to_string().contains("результат неизвестен"));
            assert_eq!(calls, packets[..=fail_at]);
        }
    }
    #[test]
    fn returns_error_and_stops_after_failed_or_partial_send() {
        let packets = vec![vec![1], vec![2], vec![3]];
        for partial in [false, true] {
            let mut calls = 0;
            let result = send_packets(&packets, |p| {
                calls += 1;
                if calls == 2 {
                    if partial {
                        Ok(0)
                    } else {
                        Err(io::Error::new(io::ErrorKind::Other, "test"))
                    }
                } else {
                    Ok(p.len())
                }
            });
            assert!(result.is_err());
            assert_eq!(calls, 2);
        }
    }
}
