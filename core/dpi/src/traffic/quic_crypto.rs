//! Синтетическая офлайн-сборка QUIC CRYPTO и TLS ClientHello.
//! На входе уже расшифрованная нагрузка Initial, НЕ UDP-пакет: модуль
//! quic_initial выполняет отдельное снятие защиты. Данные разных соединений
//! не объединять. К сети, WinDivert и активному движку модуль не подключён.
//! Даже успешная проверка QUIC Initial AEAD не устанавливает подлинность
//! отправителя: ключи Initial выводятся из публичного connection ID.
use super::application::{inspect_tcp, Evidence};
use super::classifier::{classify, Match};
use crate::selection::Snapshot;

pub const MAX_CRYPTO_BYTES: usize = 65_535;
const MAX_PACKET_BYTES: usize = 65_535;
const MAX_FRAMES: usize = 256;
const MAX_ACK_RANGES: u64 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidLimit,
    TooLarge,
    Truncated,
    UnsupportedFrame,
    InvalidAck,
    OutsideWindow,
    ConflictingOverlap,
    Poisoned,
}

/// Префикс CRYPTO offset=0 одного экземпляра соединения. Сам не связывает
/// данные с конкретным потоком и не ограничивает общее число экземпляров.
pub struct CryptoPrefix {
    data: Vec<Option<u8>>,
    contiguous: usize,
    poisoned: bool,
}

fn varint(input: &mut &[u8]) -> Result<u64, Error> {
    let first = *input.first().ok_or(Error::Truncated)?;
    let size = 1usize << (first >> 6);
    if input.len() < size {
        return Err(Error::Truncated);
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &input[1..size] {
        value = (value << 8) | u64::from(*byte);
    }
    *input = &input[size..];
    Ok(value)
}

fn ack(input: &mut &[u8], ecn: bool) -> Result<(), Error> {
    let largest = varint(input)?;
    let _delay = varint(input)?;
    let count = varint(input)?;
    let first = varint(input)?;
    if count > MAX_ACK_RANGES || first > largest {
        return Err(Error::InvalidAck);
    }
    let mut smallest = largest - first;
    for _ in 0..count {
        let gap = varint(input)?;
        let range = varint(input)?;
        let top = smallest
            .checked_sub(gap.checked_add(2).ok_or(Error::InvalidAck)?)
            .ok_or(Error::InvalidAck)?;
        smallest = top.checked_sub(range).ok_or(Error::InvalidAck)?;
    }
    if ecn {
        for _ in 0..3 {
            let _ = varint(input)?;
        }
    }
    Ok(())
}

impl CryptoPrefix {
    pub fn new(limit: usize) -> Result<Self, Error> {
        if limit == 0 || limit > MAX_CRYPTO_BYTES {
            return Err(Error::InvalidLimit);
        }
        Ok(Self {
            data: vec![None; limit],
            contiguous: 0,
            poisoned: false,
        })
    }

    /// Принимает только набор PADDING/PING/ACK/CRYPTO frames, полученных для
    /// одного Initial. Фрагменты могут приходить не по порядку; идентичные
    /// повторы допускаются. Неизвестный frame, конфликт или ошибка границ
    /// отзывают предыдущее свидетельство и блокируют экземпляр. Весь набор
    /// проверяется до фиксации; таймауты и смена connection ID — задача владельца.
    pub fn insert_plaintext(&mut self, plaintext: &[u8]) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let result = self.checked_insert(plaintext);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn checked_insert(&mut self, plaintext: &[u8]) -> Result<(), Error> {
        if plaintext.len() > MAX_PACKET_BYTES {
            return Err(Error::TooLarge);
        }
        let mut input = plaintext;
        let mut fragments: Vec<(usize, &[u8])> = Vec::new();
        let mut frames = 0usize;
        while !input.is_empty() {
            frames += 1;
            if frames > MAX_FRAMES {
                return Err(Error::TooLarge);
            }
            match varint(&mut input)? {
                0 => {
                    // Объединяем последовательные однобайтовые PADDING, в т.ч.
                    // характерные для QUIC Initial ~1200 байт, в одну итерацию.
                    let n = input.iter().take_while(|&&b| b == 0).count();
                    input = &input[n..];
                }
                1 => {}
                2 => ack(&mut input, false)?,
                3 => ack(&mut input, true)?,
                6 => {
                    let offset =
                        usize::try_from(varint(&mut input)?).map_err(|_| Error::OutsideWindow)?;
                    let length =
                        usize::try_from(varint(&mut input)?).map_err(|_| Error::OutsideWindow)?;
                    let end = offset.checked_add(length).ok_or(Error::OutsideWindow)?;
                    if end > self.data.len() {
                        return Err(Error::OutsideWindow);
                    }
                    if length > input.len() {
                        return Err(Error::Truncated);
                    }
                    let (value, rest) = input.split_at(length);
                    fragments.push((offset, value));
                    input = rest;
                }
                _ => return Err(Error::UnsupportedFrame),
            }
        }
        // Проверка конфликтов, включая перекрытия между frames одного пакета,
        // проводится на копии и фиксируется только после полной проверки.
        let mut next = self.data.clone();
        for (offset, fragment) in fragments {
            for (slot, &value) in next[offset..offset + fragment.len()]
                .iter_mut()
                .zip(fragment)
            {
                if slot.is_some_and(|old| old != value) {
                    return Err(Error::ConflictingOverlap);
                }
                *slot = Some(value);
            }
        }
        let mut contiguous = self.contiguous;
        while contiguous < next.len() && next[contiguous].is_some() {
            contiguous += 1;
        }
        self.data = next;
        self.contiguous = contiguous;
        Ok(())
    }

    /// Извлекает только ClientHello с начала CRYPTO stream. TLS record создаётся
    /// исключительно в памяти для использования общего парсера: в QUIC TLS
    /// records на проводе отсутствуют. ECH наружный SNI не считается целью.
    /// Результат — предварительный синтаксический признак, не доказательство
    /// принадлежности к выбранному соединению и не авторизация обработки.
    pub fn evidence(&self) -> Result<Evidence, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if self.contiguous < 4 {
            return Ok(Evidence::Unknown);
        }
        let byte = |i: usize| self.data[i].expect("contiguous prefix");
        if byte(0) != 1 {
            return Ok(Evidence::Unknown);
        }
        let len = ((byte(1) as usize) << 16) | ((byte(2) as usize) << 8) | byte(3) as usize;
        let Some(total) = len.checked_add(4) else {
            return Ok(Evidence::Unknown);
        };
        if total > MAX_CRYPTO_BYTES || total > self.contiguous {
            return Ok(Evidence::Unknown);
        }
        let mut record = vec![22, 3, 3];
        record.extend_from_slice(&(total as u16).to_be_bytes());
        record.extend(
            self.data[..total]
                .iter()
                .map(|b| b.expect("contiguous prefix")),
        );
        Ok(inspect_tcp(&record, true))
    }

    /// Офлайн-сопоставление со снимком выбранных доменов. В отличие от live
    /// маршрутизации не подтверждает источник данных и не выдаёт право на send.
    pub fn target_candidate(&self, snapshot: &Snapshot) -> Result<Match, Error> {
        Ok(classify(snapshot, &self.evidence()?, None))
    }
}
