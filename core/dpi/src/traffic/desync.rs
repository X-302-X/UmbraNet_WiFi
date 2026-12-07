//! Активный TCP/TLS desync-движок:
//! - семантический поиск позиций разреза (SNI, Host, SLD, Method, Mid, Offset);
//! - AutoTTL на основе входящего TTL сервера;
//! - генерация fake-пакетов (TTL, BadSum, BadSeq, TCP MD5SIG option);
//! - multisplit и disorder для IPv4/IPv6 TCP (включая пакеты с TCP options);
//! - TLS record split (разбиение TLS ClientHello на несколько TLS-записей).

use super::packet::{parse_ip, PacketError, Protocol};

pub const MAX_DESYNC_PACKETS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesyncError {
    Packet(PacketError),
    Unsupported,
    EmptyPayload,
    InvalidConfig,
    TooManyPackets,
}

/// Верхний предел перекрытия сегментов.
///
/// В zapret `--dpi-desync-split-seqovl` штатно доходит до 681 (uz1) и 620
/// (Flowseal 2.0.0), а ограничение 256 просто срезало перекрытие до
/// бесполезного огрызка. Предел нужен только как защита от мусора в профиле.
const MAX_SEQ_OVERLAP: usize = 1500;

/// Способ задания позиции разреза в TCP payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitPos {
    /// Точное смещение от начала payload (1..len).
    Offset(usize),
    /// Начало имени хоста (HTTP Host или TLS SNI).
    Host,
    /// Конец имени хоста.
    EndHost,
    /// Середина домена (SLD), чтобы разорвать имя хоста пополам.
    Sld,
    /// Сразу после HTTP-метода (например, после `GET `).
    Method,
    /// Середина payload.
    Mid,
}

/// Метод «отравления» DPI для fake-пакета (чтобы DPI его принял, а сервер отбросил).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fooling {
    /// Низкий TTL (или AutoTTL).
    Ttl(u8),
    /// Намеренно неверная TCP checksum.
    BadSum,
    /// Сдвиг sequence number (выход за TCP window сервера).
    BadSeq(i32),
    /// Добавление TCP option 19 (MD5 Signature, 18 байт).
    Md5Sig,
    /// Прибавление N к значению TCP timestamp (`tcp_ts=N` в zapret2).
    ///
    /// Это главный fooling в Flowseal 2.0.0: там почти везде стоит
    /// `tcp_ts=-600000`. NegativeN сдвигает timestamp в прошлое, DPI считает
    /// пакет «старым», вне своего окна отслеживания, и пропускает его как
    /// уже виденный. Пакет при этом остаётся валидным для сервера.
    ///
    /// Работает только если у пакета есть опция TCP timestamp (kind 8),
    /// иначе делать нечего — как и в zapret.
    TcpTs(i32),
}

/// План одного desync-преобразования.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesyncPlan {
    /// Позиции разреза (для split/multisplit/disorder).
    pub splits: Vec<SplitPos>,
    /// Отправлять сегменты в обратном порядке (disorder).
    pub disorder: bool,
    /// Вставлять fake-пакет перед реальными сегментами.
    pub fake: bool,
    /// Сколько раз повторить fake-пакет.
    pub fake_repeats: u8,
    /// Методы fooling для fake-пакета.
    pub fooling: Vec<Fooling>,
    /// Кастомный payload для fake-пакета (если пусто — копируется начало реального).
    pub fake_payload: Vec<u8>,
    /// Разбить TLS ClientHello на несколько TLS-записей перед TCP-сегментацией.
    pub tls_record_split: Option<usize>,
    /// Перекрытие сегментов (`split-seqovl` в терминах zapret): сколько байт
    /// каждого следующего сегмента повторяют хвост предыдущего. Sequence number
    /// при этом НЕ сдвигается — именно повтор данных в перекрытии ломает
    /// склейку у DPI, который собирает поток по номерам последовательности.
    pub seq_overlap: Option<usize>,
    /// Образец, подставляемый в перекрытие вместо настоящих байт payload
    /// (`split-seqovl-pattern`). Пусто — перекрываем реальными байтами.
    pub overlap_pattern: Vec<u8>,
    /// Обнулять IP ID в каждом созданном сегменте (`--ip-id=zero` в zapret).
    /// Разные ID у сегментов одного потока выдают почерк отправителя; ноль
    /// делает их неотличимыми от обычного трафика.
    pub ip_id_zero: bool,
    /// `fakedsplit` из zapret2: поддельная копия перед КАЖДОЙ настоящей частью.
    ///
    /// Последовательность: fake1 → real1 → fake1 → fake2 → real2 → fake2.
    /// Настоящие части — разрез payload по `pos`; поддельные повторяют
    /// соответствующий кусок той же длины, заполненный `fake_payload`.
    /// Отличие от обычного `fake`: поддельная копия идёт вплотную к настоящей
    /// части, а не только перед всем пакетом, и у каждой части своя.
    pub fake_each_part: bool,
}

impl DesyncPlan {
    /// Fooling для НАСТОЯЩИХ частей при `fakedsplit` — пусто.
    ///
    /// В zapret настоящие части уходят с `fooling = {tcp_ts_up}`, то есть
    /// БЕЗ подмены TTL и без bad_sum: настоящий пакет обязан быть валидным,
    /// иначе соединение не установится. Раньше здесь оставался TTL — и
    /// настоящая часть уходила с подменённым TTL от подделки, чего быть
    /// не должно.
    fn no_fooling_for_real_parts(&self) -> Vec<Fooling> {
        Vec::new()
    }
}

impl Default for DesyncPlan {
    fn default() -> Self {
        Self {
            splits: vec![SplitPos::Sld],
            disorder: false,
            fake: false,
            fake_repeats: 1,
            fooling: vec![Fooling::BadSum],
            fake_payload: Vec::new(),
            tls_record_split: None,
            seq_overlap: None,
            overlap_pattern: Vec::new(),
            ip_id_zero: false,
            fake_each_part: false,
        }
    }
}

/// Вычисляет оптимальный TTL для fake-пакета на основе TTL от сервера.
/// Эвристика как в zapret: определяем исходный TTL (64 / 128 / 255),
/// считаем число хопов и вычитаем `delta`, зажимая в `[min_ttl, max_ttl]`.
pub fn auto_ttl(server_ttl: u8, delta: u8, min_ttl: u8, max_ttl: u8) -> u8 {
    let initial: u8 = if server_ttl <= 64 {
        64
    } else if server_ttl <= 128 {
        128
    } else {
        255
    };
    let hops = initial.saturating_sub(server_ttl).max(1);
    let target = hops.saturating_sub(delta).max(1);
    target.clamp(min_ttl.max(1), max_ttl.max(min_ttl.max(1)))
}

fn sum_words(bytes: &[u8]) -> u64 {
    let mut chunks = bytes.chunks_exact(2);
    let mut sum: u64 = chunks
        .by_ref()
        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u64)
        .sum();
    if let [b] = chunks.remainder() {
        sum += (*b as u64) << 8;
    }
    sum
}

fn finish_sum(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Пересчитывает IPv4 header checksum (если IPv4) и TCP checksum.
/// Образец для перекрытия сегментов по имени файла.
///
/// Образцы вшиты в бинарник: движок не должен зависеть от того, лежат ли
/// файлы рядом с exe. Неизвестное имя — пустой вектор, и тогда перекрытие
/// заполняется настоящими байтами payload (тоже рабочий режим seqovl).
pub fn load_overlap_pattern(name: &str) -> Vec<u8> {
    let base = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    match base.as_str() {
        "tls_clienthello_www_google_com.bin" => {
            include_bytes!("../../tests/fixtures/uz1/tls_clienthello_www_google_com.bin").to_vec()
        }
        "tls_clienthello_max_ru.bin" => {
            include_bytes!("../../tests/fixtures/uz1/tls_clienthello_max_ru.bin").to_vec()
        }
        "quic_initial_www_google_com.bin" => {
            include_bytes!("../../tests/fixtures/uz1/quic_initial_www_google_com.bin").to_vec()
        }
        "stun.bin" => include_bytes!("../../tests/fixtures/uz1/stun.bin").to_vec(),
        _ => Vec::new(),
    }
}

pub fn write_checksums(raw: &mut [u8], ipv6: bool, ip_len: usize) {
    let tcp_len = raw.len() - ip_len;
    raw[ip_len + 16..ip_len + 18].fill(0);
    let pseudo = if ipv6 {
        sum_words(&raw[8..40])
    } else {
        sum_words(&raw[12..20])
    };
    let tcp_sum = finish_sum(pseudo + tcp_len as u64 + 6 + sum_words(&raw[ip_len..]));
    raw[ip_len + 16..ip_len + 18].copy_from_slice(&tcp_sum.to_be_bytes());
    if !ipv6 {
        raw[10..12].fill(0);
        let ip_sum = finish_sum(sum_words(&raw[..ip_len]));
        raw[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    }
}

/// Находит диапазон `(start, end)` имени хоста в HTTP-запросе или TLS ClientHello SNI.
pub fn find_host_range(payload: &[u8]) -> Option<(usize, usize)> {
    if let Some(range) = find_tls_sni_range(payload) {
        return Some(range);
    }
    find_http_host_range(payload)
}

fn find_http_host_range(payload: &[u8]) -> Option<(usize, usize)> {
    let lower_scan_limit = payload.len().min(2048);
    let slice = &payload[..lower_scan_limit];
    for i in 0..slice.len().saturating_sub(6) {
        let is_line_start = i == 0 || (i >= 2 && slice[i - 2] == b'\r' && slice[i - 1] == b'\n');
        if !is_line_start {
            continue;
        }
        if slice[i..].len() >= 5 && slice[i..i + 5].eq_ignore_ascii_case(b"host:") {
            let mut start = i + 5;
            while start < slice.len() && (slice[start] == b' ' || slice[start] == b'\t') {
                start += 1;
            }
            let mut end = start;
            while end < slice.len()
                && slice[end] != b'\r'
                && slice[end] != b'\n'
                && slice[end] != b':'
            {
                end += 1;
            }
            if end > start {
                return Some((start, end));
            }
        }
    }
    None
}

fn find_tls_sni_range(payload: &[u8]) -> Option<(usize, usize)> {
    // TLS Record: ContentType=0x16 (Handshake), Version 0x03 0x01..0x04
    if payload.len() < 43 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    // HandshakeType=0x01 (ClientHello)
    if payload[5] != 0x01 {
        return None;
    }
    let mut pos = 9 + 2 + 32; // record(5) + hs(4) + version(2) + random(32)
    if pos >= payload.len() {
        return None;
    }
    let session_id_len = payload[pos] as usize;
    pos += 1 + session_id_len;
    if pos + 2 > payload.len() {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;
    if pos + 1 > payload.len() {
        return None;
    }
    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > payload.len() {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(payload.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // SNI list: list_len(2) + name_type(1) + name_len(2) + name
            let name_type = payload[pos + 2];
            let name_len = u16::from_be_bytes([payload[pos + 3], payload[pos + 4]]) as usize;
            let name_start = pos + 5;
            let name_end = name_start + name_len;
            if name_type == 0 && name_len > 0 && name_end <= pos + ext_len {
                return Some((name_start, name_end));
            }
        }
        pos += ext_len;
    }
    None
}

fn find_http_method_end(payload: &[u8]) -> Option<usize> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    for m in METHODS {
        if payload.starts_with(m) && payload.len() > m.len() {
            return Some(m.len());
        }
    }
    None
}

/// Преобразует список `SplitPos` в отсортированные уникальные смещения внутри `1..payload.len()`.
pub fn resolve_split_positions(payload: &[u8], positions: &[SplitPos]) -> Vec<usize> {
    if payload.len() <= 1 {
        return Vec::new();
    }
    let host_range = find_host_range(payload);
    let mut cuts = Vec::new();
    for pos in positions {
        let offset = match pos {
            SplitPos::Offset(o) => Some(*o),
            SplitPos::Host => host_range.map(|(s, _)| s),
            SplitPos::EndHost => host_range.map(|(_, e)| e),
            SplitPos::Sld => host_range.map(|(s, e)| s + (e - s) / 2),
            SplitPos::Method => find_http_method_end(payload),
            SplitPos::Mid => Some(payload.len() / 2),
        };
        if let Some(o) = offset {
            if o > 0 && o < payload.len() {
                cuts.push(o);
            }
        }
    }
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

/// Разбивает TLS Handshake record (0x16) на два TLS-записи по смещению `split_at` внутри record payload.
/// Если пакет не является одиночной TLS-записью или `split_at` вне границ — возвращает исходный payload.
pub fn split_tls_record(payload: &[u8], split_at: usize) -> Vec<u8> {
    if payload.len() < 6 || payload[0] != 0x16 || payload[1] != 0x03 {
        return payload.to_vec();
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if 5 + rec_len != payload.len() || split_at == 0 || split_at >= rec_len {
        return payload.to_vec();
    }
    let ver = [payload[1], payload[2]];
    let first_len = (split_at as u16).to_be_bytes();
    let second_len = ((rec_len - split_at) as u16).to_be_bytes();

    let mut out = Vec::with_capacity(payload.len() + 5);
    out.push(0x16);
    out.extend_from_slice(&ver);
    out.extend_from_slice(&first_len);
    out.extend_from_slice(&payload[5..5 + split_at]);

    out.push(0x16);
    out.extend_from_slice(&ver);
    out.extend_from_slice(&second_len);
    out.extend_from_slice(&payload[5 + split_at..]);
    out
}

/// Создаёт fake TCP-пакет на основе оригинального IPv4/IPv6 TCP-пакета и заданных методов `Fooling`.
pub fn build_fake_tcp(
    raw: &[u8],
    fooling: &[Fooling],
    fake_payload: &[u8],
) -> Result<Vec<u8>, DesyncError> {
    let packet = parse_ip(raw).map_err(DesyncError::Packet)?;
    if packet.protocol != Protocol::Tcp {
        return Err(DesyncError::Unsupported);
    }
    let _tcp = packet.tcp.ok_or(DesyncError::Unsupported)?;
    let ipv6 = raw[0] >> 4 == 6;
    let ip_len = if ipv6 {
        40
    } else {
        ((raw[0] & 0x0f) as usize) * 4
    };
    if raw.len() < ip_len + 20 {
        return Err(DesyncError::Unsupported);
    }
    let data_offset = raw[ip_len + 12] >> 4;
    let tcp_hdr_len = data_offset as usize * 4;
    let base_hdr_len = ip_len + tcp_hdr_len;
    if raw.len() < base_hdr_len {
        return Err(DesyncError::Unsupported);
    }

    let add_md5 = fooling.contains(&Fooling::Md5Sig);
    let extra_opts_len = if add_md5 { 20 } else { 0 }; // 18 bytes MD5 + 2 bytes NOP padding
    let payload = if fake_payload.is_empty() {
        packet.payload
    } else {
        fake_payload
    };

    let mut fake = Vec::with_capacity(base_hdr_len + extra_opts_len + payload.len());
    fake.extend_from_slice(&raw[..base_hdr_len]);
    if add_md5 {
        // TCP Option 19 (MD5 Signature): kind=19, len=18, 16 zero bytes + 2 NOPs (0x01, 0x01)
        fake.push(19);
        fake.push(18);
        fake.extend_from_slice(&[0u8; 16]);
        fake.push(1);
        fake.push(1);
        let new_doff = (data_offset + 5).min(15);
        fake[ip_len + 12] = (fake[ip_len + 12] & 0x0f) | (new_doff << 4);
    }
    fake.extend_from_slice(payload);

    // Обновляем длину IP-пакета
    if ipv6 {
        let plen = (fake.len() - 40) as u16;
        fake[4..6].copy_from_slice(&plen.to_be_bytes());
    } else {
        let tlen = fake.len() as u16;
        fake[2..4].copy_from_slice(&tlen.to_be_bytes());
    }

    // Применяем fooling
    let mut bad_sum = false;
    for f in fooling {
        match *f {
            Fooling::Ttl(ttl) => {
                if ipv6 {
                    fake[7] = ttl.max(1);
                } else {
                    fake[8] = ttl.max(1);
                }
            }
            Fooling::BadSeq(delta) => {
                let seq = u32::from_be_bytes([
                    fake[ip_len + 4],
                    fake[ip_len + 5],
                    fake[ip_len + 6],
                    fake[ip_len + 7],
                ]);
                let new_seq = seq.wrapping_add_signed(delta);
                fake[ip_len + 4..ip_len + 8].copy_from_slice(&new_seq.to_be_bytes());
            }
            Fooling::BadSum => {
                bad_sum = true;
            }
            Fooling::Md5Sig => {}
            Fooling::TcpTs(delta) => {
                shift_tcp_timestamp(&mut fake, ip_len, delta);
            }
        }
    }

    write_checksums(&mut fake, ipv6, ip_len);
    if bad_sum {
        fake[ip_len + 16] ^= 0xff;
        fake[ip_len + 17] ^= 0xff;
    }

    Ok(fake)
}

/// Сдвигает значение TCP timestamp внутри опций TCP-заголовка.
///
/// Так же, как `apply_fooling` в `zapret-lib.lua`: находится опция kind 8
/// (timestamp) длиной 10 байт (2 служебных + 8 данных), и к первым четырём
/// байтам её данных прибавляется `delta` с переполнением. Вторые четыре
/// байта (echo reply) не трогаются.
///
/// Возвращает `false`, если опции нет или она битая — тогда применять
/// нечего, и это не ошибка (в zapret тоже просто пишется в лог).
fn shift_tcp_timestamp(seg: &mut [u8], ip_len: usize, delta: i32) -> bool {
    let data_off = (seg[ip_len + 12] >> 4) as usize;
    if data_off < 5 {
        return false;
    }
    let opts_start = ip_len + 20;
    let opts_end = ip_len + data_off * 4;
    if seg.len() < opts_end {
        return false;
    }

    let mut i = opts_start;
    while i < opts_end {
        let kind = seg[i];
        // End of options: дальше только выравнивание.
        if kind == 0 {
            return false;
        }
        // NOP: однобайтовая опция.
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= opts_end {
            return false;
        }
        let len = seg[i + 1] as usize;
        if len < 2 || i + len > opts_end {
            return false;
        }
        // kind 8 — timestamp: служебные 2 байта, затем 8 байт данных.
        if kind == 8 && len == 10 {
            let ts = u32::from_be_bytes([seg[i + 2], seg[i + 3], seg[i + 4], seg[i + 5]]);
            let shifted = ts.wrapping_add_signed(delta);
            seg[i + 2..i + 6].copy_from_slice(&shifted.to_be_bytes());
            return true;
        }
        i += len;
    }
    false
}

/// Заполняет `len` байт циклическим повтором образца.
///
/// Так же работает `pattern()` в zapret: образец повторяется с начала,
/// независимо от смещения в потоке.
fn fill_pattern(pattern: &[u8], len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    if pattern.is_empty() {
        return vec![0u8; len];
    }
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(pattern[i % pattern.len()]);
    }
    out
}

/// Собирает TCP-сегмент с заданным payload и абсолютным номером
/// последовательности. Общая часть для обычных сегментов и для `fakedsplit`.
#[allow(clippy::too_many_arguments)]
fn build_segment(
    raw: &[u8],
    header_len: usize,
    ip_len: usize,
    ipv6: bool,
    seq: u32,
    ip_id: u16,
    payload: &[u8],
    psh_clear: bool,
    fooling: &[Fooling],
) -> Vec<u8> {
    let mut seg = Vec::with_capacity(header_len + payload.len());
    seg.extend_from_slice(&raw[..header_len]);
    seg.extend_from_slice(payload);

    if ipv6 {
        let plen = (seg.len() - 40) as u16;
        seg[4..6].copy_from_slice(&plen.to_be_bytes());
    } else {
        let tlen = seg.len() as u16;
        seg[2..4].copy_from_slice(&tlen.to_be_bytes());
        seg[4..6].copy_from_slice(&ip_id.to_be_bytes());
    }

    seg[ip_len + 4..ip_len + 8].copy_from_slice(&seq.to_be_bytes());

    if psh_clear {
        seg[ip_len + 13] &= !0x08;
    }
    // Настоящие части несут только подмену TTL; поддельные — весь набор fooling.
    let mut bad_sum = false;
    for f in fooling {
        match *f {
            Fooling::Ttl(ttl) => {
                if ipv6 {
                    seg[7] = ttl.max(1);
                } else {
                    seg[8] = ttl.max(1);
                }
            }
            Fooling::BadSeq(delta) => {
                let cur = u32::from_be_bytes([
                    seg[ip_len + 4],
                    seg[ip_len + 5],
                    seg[ip_len + 6],
                    seg[ip_len + 7],
                ]);
                let next = cur.wrapping_add_signed(delta);
                seg[ip_len + 4..ip_len + 8].copy_from_slice(&next.to_be_bytes());
            }
            Fooling::BadSum => bad_sum = true,
            Fooling::Md5Sig => {}
            Fooling::TcpTs(delta) => {
                // Правка опции должна идти до пересчёта контрольной суммы.
                shift_tcp_timestamp(&mut seg, ip_len, delta);
            }
        }
    }
    write_checksums(&mut seg, ipv6, ip_len);
    if bad_sum {
        seg[ip_len + 16] ^= 0xff;
        seg[ip_len + 17] ^= 0xff;
    }
    seg
}

/// `fakedsplit` из zapret2 (`lua/zapret-antidpi.lua`).
///
/// Порядок: fake1 → real1 → fake1 → fake2 → real2 → fake2, где real1/real2 —
/// разрез payload по первой позиции из `plan.splits`, а fake1/fake2 —
/// поддельные копии этих же кусков той же длины.
///
/// `seqovl` здесь уменьшает номер НАСТОЯЩЕЙ первой части и дописывает
/// образец в её начало — как в `multisplit`.
fn build_fakedsplit(
    raw: &[u8],
    plan: &DesyncPlan,
    payload: &[u8],
    header_len: usize,
    ip_len: usize,
    ipv6: bool,
    base_seq: u32,
    base_ip_id: u16,
) -> Option<Vec<Vec<u8>>> {
    let cuts = resolve_split_positions(payload, &plan.splits);
    let pos = *cuts.first()?;
    if pos == 0 || pos >= payload.len() {
        return None;
    }

    // Кусок для подделки: если задан образец — он, иначе как в zapret нули.
    let fake_bytes = fill_pattern(&plan.overlap_pattern, payload.len());
    let tail_ff = plan.fake_payload.is_empty();
    let fake_filler: Vec<u8> = if tail_ff {
        // Как в zapret (`fakepat = "\0"` по умолчанию).
        vec![0u8; payload.len()]
    } else {
        fill_pattern(&plan.fake_payload, payload.len())
    };
    let _ = fake_bytes;

    let overlap = plan.seq_overlap.unwrap_or(0).min(MAX_SEQ_OVERLAP);
    let real1_len = pos;

    // real1 = [образец seqovl][payload[0..pos]], номер сдвинут назад.
    let mut real1 = fill_pattern(&plan.overlap_pattern, overlap);
    real1.extend_from_slice(&payload[..real1_len]);
    let real2 = payload[pos..].to_vec();

    // Подделки по длине ОРИГИНАЛЬНЫХ кусков (без seqovl-образца).
    let fake1 = fake_filler[..real1_len].to_vec();
    let fake2 = fake_filler[pos..].to_vec();

    let seq1 = base_seq.wrapping_sub(overlap as u32);
    let seq2 = base_seq.wrapping_add(pos as u32);

    let ipid = |idx: u16| {
        if plan.ip_id_zero {
            0
        } else {
            base_ip_id.wrapping_add(idx)
        }
    };

    let r1 = || {
        build_segment(
            raw,
            header_len,
            ip_len,
            ipv6,
            seq1,
            ipid(0),
            &real1,
            false,
            &plan.no_fooling_for_real_parts(),
        )
    };
    let r2 = || {
        build_segment(
            raw,
            header_len,
            ip_len,
            ipv6,
            seq2,
            ipid(1),
            &real2,
            false,
            &plan.no_fooling_for_real_parts(),
        )
    };
    let f1 = || {
        build_segment(
            raw,
            header_len,
            ip_len,
            ipv6,
            base_seq,
            ipid(2),
            &fake1,
            false,
            &plan.fooling,
        )
    };
    let f2 = || {
        build_segment(
            raw,
            header_len,
            ip_len,
            ipv6,
            seq2,
            ipid(3),
            &fake2,
            false,
            &plan.fooling,
        )
    };

    let mut out = Vec::new();
    let repeats = plan.fake_repeats.max(1);
    for _ in 0..repeats {
        out.push(f1());
    }
    out.push(r1());
    for _ in 0..repeats {
        out.push(f1());
    }
    for _ in 0..repeats {
        out.push(f2());
    }
    out.push(r2());
    for _ in 0..repeats {
        out.push(f2());
    }
    Some(out)
}

/// Применяет `DesyncPlan` к реальному IPv4/IPv6 TCP-пакету и возвращает
/// последовательность готовых к отправке IP-пакетов.
pub fn apply_desync(raw: &[u8], plan: &DesyncPlan) -> Result<Vec<Vec<u8>>, DesyncError> {
    let packet = parse_ip(raw).map_err(DesyncError::Packet)?;
    if packet.protocol != Protocol::Tcp {
        return Err(DesyncError::Unsupported);
    }
    let tcp = packet.tcp.ok_or(DesyncError::Unsupported)?;
    if packet.payload.is_empty() {
        return Err(DesyncError::EmptyPayload);
    }

    let ipv6 = raw[0] >> 4 == 6;
    let ip_len = if ipv6 {
        40
    } else {
        ((raw[0] & 0x0f) as usize) * 4
    };
    if raw.len() < ip_len + 20 {
        return Err(DesyncError::Unsupported);
    }
    let tcp_hdr_len = (raw[ip_len + 12] >> 4) as usize * 4;
    let header_len = ip_len + tcp_hdr_len;
    if raw.len() < header_len {
        return Err(DesyncError::Unsupported);
    }

    let working_payload = match plan.tls_record_split {
        Some(pos) => split_tls_record(packet.payload, pos),
        None => packet.payload.to_vec(),
    };

    let mut segments = Vec::new();
    let mut start = 0usize;
    let base_seq = tcp.sequence;
    let base_ip_id = if ipv6 {
        0
    } else {
        u16::from_be_bytes([raw[4], raw[5]])
    };

    // fakedsplit — отдельная последовательность пакетов, обычная сегментация
    // для него не подходит: подделка идёт перед каждой настоящей частью.
    if plan.fake_each_part {
        if let Some(out) = build_fakedsplit(
            raw,
            plan,
            &working_payload,
            header_len,
            ip_len,
            ipv6,
            base_seq,
            base_ip_id,
        ) {
            if out.len() > MAX_DESYNC_PACKETS {
                return Err(DesyncError::TooManyPackets);
            }
            return Ok(out);
        }
        return Err(DesyncError::Unsupported);
    }

    let cuts = resolve_split_positions(&working_payload, &plan.splits);
    let boundaries: Vec<usize> = cuts
        .iter()
        .copied()
        .chain(std::iter::once(working_payload.len()))
        .collect();

    // Семантика seqovl как в zapret (проверено по zapret2,
    // `lua/zapret-antidpi.lua`, функция `multisplit`):
    //
    //   `seqovl` уменьшает sequence number ПЕРВОГО сегмента на N и добавляет
    //   N байт образца В НАЧАЛО этого сегмента. Остальные сегменты идут как
    //   обычно, с обычными номерами.
    //
    //   part = pattern(pat, 1, seqovl) .. part
    //   send(part, seq = pos_start - 1 - seqovl)
    //
    // Раньше здесь повторялся хвост прошлого сегмента перед каждым разрезом.
    // Это другой механизм: он не уменьшал номер первого сегмента, а значит
    // главное — сдвиг потока назад, из-за которого DPI склеивает данные
    // неверно — не происходило вовсе.
    //
    // Если образец не задан, zapret заполняет перекрытие нулями.
    let overlap = plan.seq_overlap.unwrap_or(0).min(MAX_SEQ_OVERLAP);

    for (idx, &end) in boundaries.iter().enumerate() {
        // Перекрытие только у первого сегмента.
        let overlap_len = if idx == 0 { overlap } else { 0 };

        let mut seg = Vec::with_capacity(header_len + overlap_len + (end - start));
        seg.extend_from_slice(&raw[..header_len]);
        // Сначала образец, потом настоящие данные сегмента.
        if overlap_len > 0 {
            if plan.overlap_pattern.is_empty() {
                seg.extend(std::iter::repeat(0u8).take(overlap_len));
            } else {
                let pattern = &plan.overlap_pattern;
                for i in 0..overlap_len {
                    seg.push(pattern[i % pattern.len()]);
                }
            }
        }
        seg.extend_from_slice(&working_payload[start..end]);

        if ipv6 {
            let plen = (seg.len() - 40) as u16;
            seg[4..6].copy_from_slice(&plen.to_be_bytes());
        } else {
            let tlen = seg.len() as u16;
            seg[2..4].copy_from_slice(&tlen.to_be_bytes());
            let ip_id = if plan.ip_id_zero {
                0
            } else {
                base_ip_id.wrapping_add(idx as u16)
            };
            seg[4..6].copy_from_slice(&ip_id.to_be_bytes());
        }

        // Номер последовательности указывает на начало сегмента, включая
        // добавленный образец. У первого сегмента он на `overlap` МЕНЬШЕ
        // исходного и уходит в отрицательную область — по модулю 2^32 это
        // нормально и именно этого ждёт TCP. `saturating_sub` здесь был бы
        // ошибкой: он обнулял сдвиг ровно там, где перекрытие и начинается.
        let seq_offset = (start as i64 - overlap_len as i64) as u32;
        let seg_seq = base_seq.wrapping_add(seq_offset);
        seg[ip_len + 4..ip_len + 8].copy_from_slice(&seg_seq.to_be_bytes());

        // PSH оставляем только на последнем сегменте
        if idx + 1 < boundaries.len() {
            seg[ip_len + 13] &= !0x08;
        }

        write_checksums(&mut seg, ipv6, ip_len);
        segments.push(seg);
        start = end;
    }

    if plan.disorder && segments.len() > 1 {
        segments.reverse();
    }

    let mut out = Vec::new();
    if plan.fake {
        let repeats = plan.fake_repeats.max(1);
        for _ in 0..repeats {
            if out.len() >= MAX_DESYNC_PACKETS {
                return Err(DesyncError::TooManyPackets);
            }
            out.push(build_fake_tcp(raw, &plan.fooling, &plan.fake_payload)?);
        }
    }

    if out.len() + segments.len() > MAX_DESYNC_PACKETS {
        return Err(DesyncError::TooManyPackets);
    }
    out.extend(segments);
    Ok(out)
}
