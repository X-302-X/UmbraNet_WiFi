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
/// В эталонной реализации `--dpi-desync-split-seqovl` штатно доходит до 681 (uz1) и 620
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
    /// Начало имени хоста + N байт (`host+N` в zapret2).
    HostPlus(usize),
    /// Начало имени хоста − N байт.
    HostMinus(usize),
    /// Конец имени хоста.
    EndHost,
    /// Конец имени хоста + N байт (`endhost+N` в zapret2).
    EndHostPlus(usize),
    /// Конец имени хоста − N байт (`endhost-N` в zapret2, напр. `endhost-1`).
    EndHostMinus(usize),
    /// Середина домена (SLD), чтобы разорвать имя хоста пополам.
    ///
    /// Историческое имя движка: это середина ВСЕГО hostname, а не zapret2
    /// `sld` (там `sld` — начало метки второго уровня). Для точных
    /// zapret2-маркеров ниже есть `SldStart`/`MidSld`.
    Sld,
    /// Середина всего hostname + N байт.
    SldPlus(usize),
    /// Середина всего hostname − N байт.
    SldMinus(usize),
    /// Начало метки второго уровня (SLD): для `www.youtube.com` это
    /// начало `youtube`, для `youtube.com` — начало `youtube`.
    SldStart,
    /// Начало SLD + N байт (`sld+N` в zapret2, напр. `sld+3`).
    SldStartPlus(usize),
    /// Начало SLD − N байт.
    SldStartMinus(usize),
    /// Середина метки второго уровня (`midsld` в zapret2).
    MidSld,
    /// Середина SLD + N байт (`midsld+N` в zapret2, напр. `midsld+2`).
    MidSldPlus(usize),
    /// Середина SLD − N байт.
    MidSldMinus(usize),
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
    /// Сдвиг acknowledgment number (`tcp_ack=N` в zapret2/Flowseal):
    /// fake уходит с ACK вне окна сервера, сервер его отбрасывает,
    /// а DPI успевает разобрать payload.
    BadAck(i32),
    /// Обнуление IPv4 ID (`ip_id=zero` в zapret2): у fake и/или сегментов
    /// поля IP ID становятся нулевыми, как в Flowseal ALT11.
    IpIdZero,
    /// Добавление TCP option 19 (MD5 Signature, 18 байт).
    Md5Sig,
    /// Прибавление N к значению TCP timestamp (`tcp_ts=N`, upstream).
    ///
    /// Это главный fooling в Flowseal 2.0.0: там почти везде стоит
    /// `tcp_ts=-600000`. NegativeN сдвигает timestamp в прошлое, DPI считает
    /// пакет «старым», вне своего окна отслеживания, и пропускает его как
    /// уже виденный. Пакет при этом остаётся валидным для сервера.
    ///
    /// Работает только если у пакета есть опция TCP timestamp (kind 8),
    /// иначе делать нечего — как и в эталоне.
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
    /// Перекрытие сегментов (`split-seqovl`): сколько байт
    /// каждого следующего сегмента повторяют хвост предыдущего. Sequence number
    /// при этом НЕ сдвигается — именно повтор данных в перекрытии ломает
    /// склейку у DPI, который собирает поток по номерам последовательности.
    pub seq_overlap: Option<usize>,
    /// Образец, подставляемый в перекрытие вместо настоящих байт payload
    /// (`split-seqovl-pattern`). Пусто — перекрываем реальными байтами.
    pub overlap_pattern: Vec<u8>,
    /// Обнулять IP ID в каждом созданном сегменте (`--ip-id=zero`).
    /// Разные ID у сегментов одного потока выдают почерк отправителя; ноль
    /// делает их неотличимыми от обычного трафика.
    pub ip_id_zero: bool,
    /// Подмена SNI во фальшивом TLS ClientHello (`sni=` в zapret2).
    pub tls_sni: Option<String>,
    /// `fakedsplit` (upstream): поддельная копия перед КАЖДОЙ настоящей частью.
    ///
    /// Последовательность: fake1 → real1 → fake1 → fake2 → real2 → fake2.
    /// Настоящие части — разрез payload по `pos`; поддельные повторяют
    /// соответствующий кусок той же длины, заполненный `fake_payload`.
    /// Отличие от обычного `fake`: поддельная копия идёт вплотную к настоящей
    /// части, а не только перед всем пакетом, и у каждой части своя.
    pub fake_each_part: bool,
    /// `fakeddisorder`: то же самое, но части уходят в обратном порядке
    /// (сначала вторая), а `seq_overlap` сдвигает номер ВТОРОЙ части.
    pub fake_each_part_reversed: bool,
    /// `hostfakesplit`: разрез по границам Host/SNI, между настоящими
    /// частями вставляются поддельные hostname той же длины.
    pub host_fake_split: Option<HostFakeSplitPlan>,
    /// `multidisorder` (zapret2): части уходят в обратном порядке, а
    /// перекрытие (seqovl) ставится не на первую, а на ВТОРУЮ часть
    /// исходного порядка. Это другая семантика, чем `disorder` +
    /// `seq_overlap` (там перекрытие на первой части) — см.
    /// `multidisorder_send` в zapret2 `zapret-antidpi.lua`.
    pub multidisorder: bool,
    /// `tls_mod` для fake TLS-ClientHello (`fake` в zapret2):
    /// rnd/dupsid/rndsni/sni/padencap применяются к копии настоящего
    /// ClientHello, уходящей как fake. Настоящий пакет не меняется.
    pub tls_mod: Option<TlsModOptions>,
    /// `tcpseg` (zapret2): перед настоящими сегментами уходит дубликат
    /// одного диапазона payload отдельным сегментом со сдвинутым seq.
    pub tcpseg: Option<TcpSegPlan>,
    /// Дополнительные группы fake-пакетов после основной (`fake`/`tls_mod`).
    ///
    /// В zapret2 профиль — цепочка lua-desync инстансов: сначала
    /// `fake:blob=zero4…repeats=7`, потом `fake:tls_mod=…repeats=6`, потом
    /// `multisplit`. Основная группа плана (fake/fake_repeats/fooling/
    /// fake_payload/tls_mod) покрывает только первый инстанс, остальные
    /// идут сюда по порядку и уходят перед настоящими сегментами.
    pub extra_fakes: Vec<FakeGroupPlan>,
}

/// Одна группа fake-пакетов zapret2-цепочки (`fake:blob=…:repeats=…`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeGroupPlan {
    /// Payload fake-пакета; пусто — копия настоящего payload
    /// (с применением `tls_mod`, если задан).
    pub payload: Vec<u8>,
    pub repeats: u8,
    pub fooling: Vec<Fooling>,
    pub tls_mod: Option<TlsModOptions>,
    pub sni: Option<String>,
}

/// Модификации fake TLS ClientHello (`tls_mod` в zapret2, C `TLSMod`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsModOptions {
    /// Случайные `random` (32 байта) и session id.
    pub rnd: bool,
    /// Скопировать session id из настоящего ClientHello (после rnd).
    pub dupsid: bool,
    /// Случайный SNI той же длины.
    pub rndsni: bool,
    /// Конкретный SNI (приоритет над rndsni, как порядок в C-коде:
    /// сначала sni=, затем rndsni перетирает его при обоих флагах —
    /// здесь при заданном sni rndsni игнорируется).
    pub sni: Option<String>,
    /// «Завернуть» настоящий payload в padding extension fake-записи:
    /// длины record/handshake/extensions/padding увеличиваются на
    /// длину настоящего payload — DPI видит fake как начало записи,
    /// в которой настоящий payload якобы продолжение.
    pub padencap: bool,
}

/// План `tcpseg`: дубликат диапазона `[from, to)` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSegPlan {
    pub from: SplitPos,
    /// `None` — до конца payload.
    pub to: Option<SplitPos>,
    /// Сколько байт образца ставится перед диапазоном (seq уменьшается).
    pub seqovl: usize,
    /// Образец для seqovl; пусто — нули.
    pub pattern: Vec<u8>,
    /// Fooling дубликата.
    pub fooling: Vec<Fooling>,
}

/// Параметры `hostfakesplit` (zapret2): разрез по `host`/`endhost`,
/// поддельный hostname той же длины с тем же TCP-номером.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFakeSplitPlan {
    /// Шаблон поддельного hostname (`host=` в zapret2). Пусто — случайный.
    pub host_template: Option<String>,
    /// Дополнительный разрез внутри hostname (`midhost`).
    pub midhost: Option<SplitPos>,
    /// Разрез хвоста после hostname; половинки уходят в обратном порядке.
    /// `SplitPos::Offset(usize::MAX)` — последний байт payload (маркер `-1`).
    pub disorder_after: Option<SplitPos>,
    pub nofake1: bool,
    pub nofake2: bool,
}

impl DesyncPlan {
    /// Fooling для НАСТОЯЩИХ частей при `fakedsplit` — пусто.
    ///
    /// В эталоне настоящие части уходят с `fooling = {tcp_ts_up}`, то есть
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
            fake_each_part_reversed: false,
            host_fake_split: None,
            tls_sni: None,
            multidisorder: false,
            tls_mod: None,
            tcpseg: None,
            extra_fakes: Vec::new(),
        }
    }
}

/// Вычисляет оптимальный TTL для fake-пакета на основе TTL от сервера.
/// Эвристика как в эталоне: определяем исходный TTL (64 / 128 / 255),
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
        "stun.bin" | "stun2.bin" => include_bytes!("../../tests/fixtures/uz1/stun.bin").to_vec(),
        // `zero4` в Flowseal ALT11/ALT14: fake из четырёх нулевых байт
        // (`--blob=zero4:0x00000000`): DPI видит мусорный payload до
        // настоящего ClientHello, сервер такой fake отбрасывает.
        "zero4" | "zero4.bin" => vec![0u8; 4],
        _ => Vec::new(),
    }
}

/// Образец по имени для seqovl/udplen/tcpseg: сначала файлы образцов
/// (`tls_clienthello_*.bin`, `stun.bin`), затем встроенные QUIC-блобы
/// по имени или алиасу (`quic_google`, `quic_initial_….bin`).
/// Неизвестное имя — пустой вектор.
pub fn load_pattern_blob(name: &str) -> Vec<u8> {
    let v = load_overlap_pattern(name);
    if !v.is_empty() {
        return v;
    }
    let base = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".bin").unwrap_or(&base);
    super::fakes::quic_blob(stem)
        .map(|b| b.to_vec())
        .unwrap_or_default()
}

/// Детерминированный xorshift64* для `tls_mod` (rnd/rndsni): сид
/// задаётся вызывающим, отдельного ГСЧ на каждый вызов не держим.
struct SimpleRng(u64);

impl SimpleRng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        if x == 0 {
            x = 0x9E37_79B9_7F4A_7C15;
        }
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 32) as u8
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
}

/// Применяет `tls_mod` к TLS ClientHello (обычно — к fake-копии).
///
/// Семантика zapret2 `TLSMod` (`protocol.c`): `sni=`/`rndsni` меняют
/// SNI (длины пересчитываются), затем `rnd` заполняет случайными
/// данными поля random и session id, затем `dupsid` копирует session
/// id из `reference` (настоящего ClientHello), затем `padencap`
/// увеличивает длины так, будто настоящий payload — часть padding.
/// Неприменимые моды (битая структура, нет SNI, несовпадение длин
/// session id) — неизменяемый `None` либо пропуск соответствующего
/// мода, как в эталоне (там это non-fatal с логом).
pub fn apply_tls_mod_with_seed(
    payload: &[u8],
    opts: &TlsModOptions,
    reference: Option<&[u8]>,
    seed: u64,
) -> Option<Vec<u8>> {
    if payload.len() < 44 || payload[0] != 0x16 || payload[1] != 0x03 || payload[5] != 0x01 {
        return None;
    }
    let session_id_len = payload[43] as usize;
    if 44 + session_id_len > payload.len() {
        return None;
    }
    let mut rng = SimpleRng(seed);
    let mut out: Vec<u8> = payload.to_vec();

    // --- sni= / rndsni (сначала, как в C) ---
    if let Some(host) = &opts.sni {
        out = replace_tls_sni(&out, host)?;
    } else if opts.rndsni {
        let (start, end) = find_tls_sni_range(&out)?;
        let len = end - start;
        if len == 0 {
            return None;
        }
        const TLDS: [&str; 6] = ["com", "org", "net", "edu", "gov", "biz"];
        let mut name = Vec::with_capacity(len);
        name.push(b'a' + rng.below(26) as u8);
        if len >= 7 {
            for _ in 1..(len - 4) {
                name.push(b'a' + rng.below(26) as u8);
            }
            name.push(b'.');
            name.extend_from_slice(TLDS[rng.below(TLDS.len())].as_bytes());
        } else {
            for _ in 1..len {
                // [a-z0-9] кроме первого символа
                let v = rng.below(36);
                name.push(if v < 26 {
                    b'a' + v as u8
                } else {
                    b'0' + (v - 26) as u8
                });
            }
        }
        out[start..end].copy_from_slice(&name);
    }

    // --- rnd ---
    if opts.rnd {
        for b in &mut out[11..43] {
            *b = rng.byte();
        }
        for b in &mut out[44..44 + session_id_len] {
            *b = rng.byte();
        }
    }

    // --- dupsid / padencap требуют reference ---
    if let Some(reference) = reference {
        if opts.dupsid
            && reference.len() >= 44
            && reference[0] == 0x16
            && reference[5] == 0x01
            && reference[43] as usize == session_id_len
            && 44 + session_id_len <= reference.len()
        {
            out[44..44 + session_id_len]
                .copy_from_slice(&reference[44..44 + session_id_len]);
        }
        if opts.padencap {
            out = apply_padencap(&out, reference.len())?;
        }
    }
    Some(out)
}

/// Живой вариант с системным сидом.
pub fn apply_tls_mod(
    payload: &[u8],
    opts: &TlsModOptions,
    reference: Option<&[u8]>,
) -> Option<Vec<u8>> {
    apply_tls_mod_with_seed(payload, opts, reference, rand_seed_value())
}

fn rand_seed_value() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    (nanos ^ ((std::process::id() as u64).wrapping_mul(0x2545_F491_4F6C_DD1D))) | 1
}

/// `padencap`: находит (или добавляет в конец) extension 21 (padding)
/// и увеличивает все четыре поля длин на `reference_len`.
fn apply_padencap(payload: &[u8], reference_len: usize) -> Option<Vec<u8>> {
    // Разбор как в replace_tls_sni: ext_total_len_pos и границы.
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if 5 + record_len != payload.len() {
        return None;
    }
    let hs_len = ((payload[6] as usize) << 16) | ((payload[7] as usize) << 8) | payload[8] as usize;
    if 9 + hs_len != payload.len() {
        return None;
    }
    let mut pos = 9 + 2 + 32;
    if pos >= payload.len() {
        return None;
    }
    pos += 1 + payload[pos] as usize;
    if pos + 2 > payload.len() {
        return None;
    }
    pos += 2 + u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    if pos >= payload.len() {
        return None;
    }
    pos += 1 + payload[pos] as usize;
    if pos + 2 > payload.len() {
        return None;
    }
    let ext_total_len_pos = pos;
    let ext_total_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.checked_add(ext_total_len)?;
    if ext_end != payload.len() {
        return None;
    }
    let mut padlen_offset: Option<usize> = None;
    let mut p = pos;
    while p + 4 <= ext_end {
        let ty = u16::from_be_bytes([payload[p], payload[p + 1]]);
        let elen = u16::from_be_bytes([payload[p + 2], payload[p + 3]]) as usize;
        if p + 4 + elen > ext_end {
            return None;
        }
        if ty == 21 {
            if p + 4 + elen != ext_end {
                return None; // padding не в конце — как в эталоне, fatal
            }
            padlen_offset = Some(p + 2);
            break;
        }
        p += 4 + elen;
    }
    let mut out = payload.to_vec();
    let padlen_offset = match padlen_offset {
        Some(off) => off,
        None => {
            // Добавить пустой padding extension в конец.
            let off = out.len() + 2;
            out.extend_from_slice(&[0, 21, 0, 0]);
            let adj16 = |buf: &mut [u8], at: usize, delta: usize| -> Option<()> {
                let v = u16::from_be_bytes([buf[at], buf[at + 1]]) as usize + delta;
                let v = u16::try_from(v).ok()?;
                buf[at..at + 2].copy_from_slice(&v.to_be_bytes());
                Some(())
            };
            adj16(&mut out, ext_total_len_pos, 4)?;
            adj16(&mut out, 3, 4)?;
            let hs = ((out[6] as usize) << 16) | ((out[7] as usize) << 8) | out[8] as usize;
            let hs = u32::try_from(hs.checked_add(4)?).ok()?;
            if hs > 0x00ff_ffff {
                return None;
            }
            out[6..9].copy_from_slice(&hs.to_be_bytes()[1..]);
            off
        }
    };
    // Увеличить длины на reference_len (с проверкой переполнения).
    let add16 = |buf: &mut [u8], at: usize| -> Option<()> {
        let v = u16::from_be_bytes([buf[at], buf[at + 1]]) as usize + reference_len;
        let v = u16::try_from(v).ok()?;
        buf[at..at + 2].copy_from_slice(&v.to_be_bytes());
        Some(())
    };
    add16(&mut out, 3)?;
    let hs = ((out[6] as usize) << 16) | ((out[7] as usize) << 8) | out[8] as usize;
    let hs = hs.checked_add(reference_len)?;
    if hs > 0x00ff_ffff {
        return None;
    }
    out[6..9].copy_from_slice(&(hs as u32).to_be_bytes()[1..]);
    add16(&mut out, ext_total_len_pos)?;
    add16(&mut out, padlen_offset)?;
    Some(out)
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

/// Подмена SNI внутри исходящего TLS ClientHello (`sni=` в zapret2).
/// Имя может быть и короче, и длиннее исходного: запись перестраивается,
/// все поля длин пересчитываются (record, handshake, блок extensions,
/// длины SNI-расширения, списка и имени).
///
/// Возвращает `None`, если это не ClientHello с SNI или данные биты —
/// тогда fake-пакет отправляется без изменений.
pub fn replace_tls_sni(payload: &[u8], host: &str) -> Option<Vec<u8>> {
    if payload.len() < 43 || payload[0] != 0x16 || payload[1] != 0x03 || payload[5] != 0x01 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if 5 + record_len != payload.len() {
        // Не ClientHello в одном record — подмену не делаем.
        return None;
    }
    let hs_len = u32::from_be_bytes([0, payload[6], payload[7], payload[8]]) as usize;
    if 9 + hs_len != payload.len() {
        return None;
    }
    let mut pos = 9 + 2 + 32;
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
    let ext_total_len_pos = pos;
    let ext_total_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.checked_add(ext_total_len)?;
    if ext_end != payload.len() {
        // Хвостовые данные record не поддерживаем: смещения после подмены
        // не пересчитать надёжно.
        return None;
    }

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        let ext_len_pos = pos + 2;
        let ext_data = pos + 4;
        if ext_data + ext_len > ext_end {
            return None;
        }
        if ext_type == 0x0000 {
            if ext_len < 5 || ext_data + ext_len > ext_end {
                return None;
            }
            let list_len = u16::from_be_bytes([payload[ext_data], payload[ext_data + 1]]) as usize;
            if ext_data + 2 + list_len > ext_data + ext_len {
                return None;
            }
            let name_type = payload[ext_data + 2];
            let name_len =
                u16::from_be_bytes([payload[ext_data + 3], payload[ext_data + 4]]) as usize;
            let name_start = ext_data + 5;
            let name_end = name_start.checked_add(name_len)?;
            if name_type != 0 || name_len == 0 || name_end > ext_data + ext_len {
                return None;
            }
            let new_host = host.as_bytes();
            if new_host.len() > u16::MAX as usize {
                return None;
            }
            let delta = new_host.len() as i64 - name_len as i64;
            let adj = |v: u64| -> Option<u64> {
                let r = v as i64 + delta;
                (r >= 0).then_some(r as u64)
            };
            let record_len_new = adj(record_len as u64)?;
            let hs_len_new = adj(hs_len as u64)?;
            let ext_total_len_new = adj(ext_total_len as u64)?;
            let ext_len_new = adj(ext_len as u64)?;
            let list_len_new = adj(list_len as u64)?;
            if record_len_new > u16::MAX as u64
                || hs_len_new > 0x00ff_ffff
                || ext_total_len_new > u16::MAX as u64
                || ext_len_new > u16::MAX as u64
                || list_len_new > u16::MAX as u64
            {
                return None;
            }
            let mut out = Vec::with_capacity((payload.len() as i64 + delta) as usize);
            out.extend_from_slice(&payload[..name_start]);
            out.extend_from_slice(new_host);
            out.extend_from_slice(&payload[name_end..]);
            out[3..5].copy_from_slice(&(record_len_new as u16).to_be_bytes());
            let hsb = (hs_len_new as u32).to_be_bytes();
            out[6..9].copy_from_slice(&hsb[1..]);
            out[ext_total_len_pos..ext_total_len_pos + 2]
                .copy_from_slice(&(ext_total_len_new as u16).to_be_bytes());
            out[ext_len_pos..ext_len_pos + 2].copy_from_slice(&(ext_len_new as u16).to_be_bytes());
            out[ext_data..ext_data + 2].copy_from_slice(&(list_len_new as u16).to_be_bytes());
            out[ext_data + 3..ext_data + 5]
                .copy_from_slice(&(new_host.len() as u16).to_be_bytes());
            return Some(out);
        }
        pos = ext_data + ext_len;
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
    // После http_methodeol запрос начинается с CRLF — метод сдвинут.
    let mut skip = 0usize;
    while skip < payload.len() && (payload[skip] == b'\r' || payload[skip] == b'\n') {
        skip += 1;
    }
    let rest = &payload[skip..];
    for m in METHODS {
        if rest.starts_with(m) && rest.len() > m.len() {
            return Some(skip + m.len());
        }
    }
    None
}

/// Диапазон метки второго уровня (SLD) внутри hostname из `host_range`:
/// предпоследняя метка (`youtube` в `www.youtube.com`), а при одном
/// имени — весь hostname.
fn sld_label_range(payload: &[u8], start: usize, end: usize) -> Option<(usize, usize)> {
    let mut labels: Vec<(usize, usize)> = Vec::new();
    let mut s = start;
    for i in start..end {
        if payload[i] == b'.' {
            if i > s {
                labels.push((s, i));
            }
            s = i + 1;
        }
    }
    if end > s {
        labels.push((s, end));
    }
    if labels.len() >= 2 {
        Some(labels[labels.len() - 2])
    } else {
        labels.into_iter().next()
    }
}

/// Разрешить маркер позиции в знаковое смещение от начала payload:
/// дельта-варианты (`sld+3`, `endhost-1`, `midsld+2` в zapret2) считаются
/// от базового маркера. Границы проверяет вызывающий.
fn resolve_marker_offset(payload: &[u8], pos: &SplitPos) -> Option<i64> {
    let (base, delta): (&SplitPos, i64) = match pos {
        SplitPos::HostPlus(n) => (&SplitPos::Host, *n as i64),
        SplitPos::HostMinus(n) => (&SplitPos::Host, -(*n as i64)),
        SplitPos::EndHostPlus(n) => (&SplitPos::EndHost, *n as i64),
        SplitPos::EndHostMinus(n) => (&SplitPos::EndHost, -(*n as i64)),
        SplitPos::SldPlus(n) => (&SplitPos::Sld, *n as i64),
        SplitPos::SldMinus(n) => (&SplitPos::Sld, -(*n as i64)),
        SplitPos::SldStartPlus(n) => (&SplitPos::SldStart, *n as i64),
        SplitPos::SldStartMinus(n) => (&SplitPos::SldStart, -(*n as i64)),
        SplitPos::MidSldPlus(n) => (&SplitPos::MidSld, *n as i64),
        SplitPos::MidSldMinus(n) => (&SplitPos::MidSld, -(*n as i64)),
        other => (other, 0),
    };
    let host_range = find_host_range(payload);
    let sld_range = host_range.and_then(|(s, e)| sld_label_range(payload, s, e));
    let value = match base {
        SplitPos::Offset(o) => Some(*o as i64),
        SplitPos::Host => host_range.map(|(s, _)| s as i64),
        SplitPos::EndHost => host_range.map(|(_, e)| e as i64),
        SplitPos::Sld => host_range.map(|(s, e)| (s + (e - s) / 2) as i64),
        SplitPos::SldStart => sld_range.map(|(s, _)| s as i64),
        SplitPos::MidSld => sld_range.map(|(s, e)| (s + (e - s) / 2) as i64),
        SplitPos::Method => find_http_method_end(payload).map(|v| v as i64),
        SplitPos::Mid => Some((payload.len() / 2) as i64),
        // Дельта-варианты уже развёрнуты выше в (база, дельта).
        SplitPos::HostPlus(_)
        | SplitPos::HostMinus(_)
        | SplitPos::EndHostPlus(_)
        | SplitPos::EndHostMinus(_)
        | SplitPos::SldPlus(_)
        | SplitPos::SldMinus(_)
        | SplitPos::SldStartPlus(_)
        | SplitPos::SldStartMinus(_)
        | SplitPos::MidSldPlus(_)
        | SplitPos::MidSldMinus(_) => None,
    }?;
    value.checked_add(delta)
}

/// Преобразует список `SplitPos` в отсортированные уникальные смещения внутри `1..payload.len()`.
pub fn resolve_split_positions(payload: &[u8], positions: &[SplitPos]) -> Vec<usize> {
    if payload.len() <= 1 {
        return Vec::new();
    }
    let mut cuts = Vec::new();
    for pos in positions {
        if let Some(o) = resolve_marker_offset(payload, pos) {
            if o > 0 && (o as usize) < payload.len() {
                cuts.push(o as usize);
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
    sni: Option<&str>,
) -> Result<Vec<u8>, DesyncError> {
    build_fake_tcp_with_tls_mod(raw, fooling, fake_payload, sni, None)
}

/// То же с `tls_mod`: модификации применяются к payload копии
/// (reference для dupsid/padencap — сам настоящий ClientHello).
pub fn build_fake_tcp_with_tls_mod(
    raw: &[u8],
    fooling: &[Fooling],
    fake_payload: &[u8],
    sni: Option<&str>,
    tls_mod: Option<&TlsModOptions>,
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
    let base_payload: &[u8] = if fake_payload.is_empty() {
        packet.payload
    } else {
        fake_payload
    };
    let owned = sni.and_then(|host| replace_tls_sni(base_payload, host));
    let after_sni: &[u8] = owned.as_deref().unwrap_or(base_payload);
    let modded = tls_mod.and_then(|opts| apply_tls_mod(after_sni, opts, Some(base_payload)));
    let payload: &[u8] = modded.as_deref().unwrap_or(after_sni);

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
            Fooling::BadAck(delta) => {
                let ack = u32::from_be_bytes([
                    fake[ip_len + 8],
                    fake[ip_len + 9],
                    fake[ip_len + 10],
                    fake[ip_len + 11],
                ]);
                let new_ack = ack.wrapping_add_signed(delta);
                fake[ip_len + 8..ip_len + 12].copy_from_slice(&new_ack.to_be_bytes());
            }
            Fooling::IpIdZero => {
                if !ipv6 {
                    fake[4..6].copy_from_slice(&0u16.to_be_bytes());
                }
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
/// Так же, как `apply_fooling` в исходном `lib.lua`: находится опция kind 8
/// (timestamp) длиной 10 байт (2 служебных + 8 данных), и к первым четырём
/// байтам её данных прибавляется `delta` с переполнением. Вторые четыре
/// байта (echo reply) не трогаются.
///
/// Возвращает `false`, если опции нет или она битая — тогда применять
/// нечего, и это не ошибка (в эталоне тоже просто пишется в лог).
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
/// Так же работает `pattern()` в эталоне: образец повторяется с начала,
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
            Fooling::BadAck(delta) => {
                let cur = u32::from_be_bytes([
                    seg[ip_len + 8],
                    seg[ip_len + 9],
                    seg[ip_len + 10],
                    seg[ip_len + 11],
                ]);
                let next = cur.wrapping_add_signed(delta);
                seg[ip_len + 8..ip_len + 12].copy_from_slice(&next.to_be_bytes());
            }
            Fooling::IpIdZero => {
                if !ipv6 {
                    seg[4..6].copy_from_slice(&0u16.to_be_bytes());
                }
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

/// `fakedsplit` из исходного `antidpi.lua`.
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
    // Как в эталоне: позиция по умолчанию — разрез после второго байта.
    let cuts = resolve_split_positions(payload, &plan.splits);
    let pos = if plan.splits.is_empty() {
        2
    } else {
        *cuts.first()?
    };
    if pos == 0 || pos >= payload.len() {
        return None;
    }
    let reversed = plan.fake_each_part_reversed;

    // Кусок для подделки: если задан образец — он, иначе как в эталоне нули.
    let fake_filler: Vec<u8> = if plan.fake_payload.is_empty() {
        // Как в эталоне (`fakepat = "\0"` по умолчанию).
        vec![0u8; payload.len()]
    } else {
        fill_pattern(&plan.fake_payload, payload.len())
    };

    let overlap = plan.seq_overlap.unwrap_or(0).min(MAX_SEQ_OVERLAP);
    let real1_len = pos;

    // В fakedsplit seqovl сдвигает первую настоящую часть назад,
    // в fakeddisorder — вторую (первую в порядке отправки).
    let mut real1 = payload[..real1_len].to_vec();
    let mut real2 = payload[pos..].to_vec();
    let mut seq1 = base_seq;
    let mut seq2 = base_seq.wrapping_add(pos as u32);
    if reversed {
        let mut part2 = fill_pattern(&plan.overlap_pattern, overlap);
        part2.extend_from_slice(&payload[pos..]);
        real2 = part2;
        seq2 = base_seq.wrapping_add(pos as u32).wrapping_sub(overlap as u32);
    } else {
        let mut part1 = fill_pattern(&plan.overlap_pattern, overlap);
        part1.extend_from_slice(&payload[..real1_len]);
        real1 = part1;
        seq1 = base_seq.wrapping_sub(overlap as u32);
    }

    // Подделки по длине ОРИГИНАЛЬНЫХ кусков (без seqovl-образца).
    let fake1 = fake_filler[..real1_len].to_vec();
    let fake2 = fake_filler[pos..].to_vec();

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
            base_seq.wrapping_add(pos as u32),
            ipid(3),
            &fake2,
            false,
            &plan.fooling,
        )
    };

    let mut out = Vec::new();
    let repeats = plan.fake_repeats.max(1);
    if reversed {
        // fakeddisorder: вторая часть (с фейками) уходит первой.
        for _ in 0..repeats {
            out.push(f2());
        }
        out.push(r2());
        for _ in 0..repeats {
            out.push(f2());
        }
        for _ in 0..repeats {
            out.push(f1());
        }
        out.push(r1());
        for _ in 0..repeats {
            out.push(f1());
        }
    } else {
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

    // tcpseg: дубликат диапазона уходит перед всем остальным.
    let tcpseg_packets: Vec<Vec<u8>> = match &plan.tcpseg {
        Some(ts) => build_tcpseg_packets(raw, packet.payload, ts).unwrap_or_default(),
        None => Vec::new(),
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
            let mut full = tcpseg_packets.clone();
            full.extend(out);
            if full.len() > MAX_DESYNC_PACKETS {
                return Err(DesyncError::TooManyPackets);
            }
            return Ok(full);
        }
        return Err(DesyncError::Unsupported);
    }

    if let Some(host_fake) = &plan.host_fake_split {
        return match build_host_fake_split(
            raw,
            plan,
            &working_payload,
            header_len,
            ip_len,
            ipv6,
            base_seq,
            base_ip_id,
            host_fake,
        ) {
            Some(packets) => {
                let mut full = tcpseg_packets.clone();
                full.extend(packets);
                if full.len() > MAX_DESYNC_PACKETS {
                    return Err(DesyncError::TooManyPackets);
                }
                Ok(full)
            }
            None => {
                let mut full = tcpseg_packets.clone();
                full.push(raw.to_vec());
                Ok(full)
            }
        };
    }

    let cuts = resolve_split_positions(&working_payload, &plan.splits);
    let boundaries: Vec<usize> = cuts
        .iter()
        .copied()
        .chain(std::iter::once(working_payload.len()))
        .collect();

    // Семантика seqovl как в эталоне (проверено по исходному
    // `antidpi.lua`, функция `multisplit`):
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
    // Если образец не задан, эталон заполняет перекрытие нулями.
    let overlap = plan.seq_overlap.unwrap_or(0).min(MAX_SEQ_OVERLAP);

    for (idx, &end) in boundaries.iter().enumerate() {
        // Перекрытие только у первого сегмента. При multidisorder
        // перекрытие ставится позже на вторую часть — здесь пропуск.
        let overlap_len = if idx == 0 && !plan.multidisorder {
            overlap
        } else {
            0
        };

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

    if plan.multidisorder && segments.len() > 1 {
        // zapret2 multidisorder_send: перекрытие — на второй части
        // исходного порядка, только если оно меньше первого разреза.
        if overlap > 0 && overlap < boundaries[0] {
            let filler = fill_pattern(&plan.overlap_pattern, overlap);
            let seg = &mut segments[1];
            let tail: Vec<u8> = seg.split_off(header_len);
            seg.extend_from_slice(&filler);
            seg.extend_from_slice(&tail);
            if ipv6 {
                let plen = (seg.len() - 40) as u16;
                seg[4..6].copy_from_slice(&plen.to_be_bytes());
            } else {
                let tlen = seg.len() as u16;
                seg[2..4].copy_from_slice(&tlen.to_be_bytes());
            }
            let cur = u32::from_be_bytes([
                seg[ip_len + 4],
                seg[ip_len + 5],
                seg[ip_len + 6],
                seg[ip_len + 7],
            ]);
            let shifted = cur.wrapping_sub(overlap as u32);
            seg[ip_len + 4..ip_len + 8].copy_from_slice(&shifted.to_be_bytes());
            write_checksums(seg, ipv6, ip_len);
        }
        segments.reverse();
    } else if plan.disorder && segments.len() > 1 {
        segments.reverse();
    }

    let mut out = tcpseg_packets;
    if plan.fake {
        let repeats = plan.fake_repeats.max(1);
        for _ in 0..repeats {
            if out.len() >= MAX_DESYNC_PACKETS {
                return Err(DesyncError::TooManyPackets);
            }
            out.push(build_fake_tcp_with_tls_mod(
                raw,
                &plan.fooling,
                &plan.fake_payload,
                plan.tls_sni.as_deref(),
                plan.tls_mod.as_ref(),
            )?);
        }
    }
    // Дополнительные fake-группы цепочки (zapret2: zero4, затем tls_mod…).
    for group in &plan.extra_fakes {
        for _ in 0..group.repeats.max(1) {
            if out.len() >= MAX_DESYNC_PACKETS {
                return Err(DesyncError::TooManyPackets);
            }
            out.push(build_fake_tcp_with_tls_mod(
                raw,
                &group.fooling,
                &group.payload,
                group.sni.as_deref(),
                group.tls_mod.as_ref(),
            )?);
        }
    }

    if out.len() + segments.len() > MAX_DESYNC_PACKETS {
        return Err(DesyncError::TooManyPackets);
    }
    out.extend(segments);
    Ok(out)
}

thread_local! {
    static RAND_STATE: std::cell::Cell<u64> = std::cell::Cell::new(rand_seed());
}

fn rand_seed() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    (nanos ^ ((std::process::id() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))) | 1
}

fn rand_next() -> u64 {
    RAND_STATE.with(|r| {
        let mut x = r.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        r.set(x);
        x
    })
}

fn rand_az() -> u8 {
    b'a' + (rand_next() % 26) as u8
}

fn rand_az09() -> u8 {
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    ALNUM[(rand_next() % 36) as usize]
}

/// Поддельный hostname длины `len` (zapret2, `genhost`).
///
/// С шаблоном: короткий шаблон обрезается справа, ровно на 1 больше —
/// добавляется точка, длиннее — случайный поддомен. Без шаблона:
/// случайное имя с одним из шести типичных TLD.
pub fn genhost(len: usize, template: Option<&str>) -> Vec<u8> {
    match template.filter(|t| !t.is_empty()) {
        Some(template) => {
            let t = template.as_bytes();
            if len <= t.len() {
                return t[t.len() - len..].to_vec();
            }
            if len == t.len() + 1 {
                let mut out = Vec::with_capacity(len);
                out.push(b'.');
                out.extend_from_slice(t);
                return out;
            }
            let mut out = Vec::with_capacity(len);
            out.push(rand_az());
            for _ in 0..(len - t.len() - 2) {
                out.push(rand_az09());
            }
            out.push(b'.');
            out.extend_from_slice(t);
            out
        }
        None => {
            const TLDS: [&[u8]; 6] = [b"com", b"org", b"net", b"edu", b"gov", b"biz"];
            if len >= 7 {
                let tld = TLDS[(rand_next() % TLDS.len() as u64) as usize];
                let mut out = Vec::with_capacity(len);
                out.push(rand_az());
                for _ in 0..(len - tld.len() - 2) {
                    out.push(rand_az09());
                }
                out.push(b'.');
                out.extend_from_slice(tld);
                out
            } else {
                let mut out = Vec::with_capacity(len);
                out.push(rand_az());
                for _ in 0..len.saturating_sub(1) {
                    out.push(rand_az09());
                }
                out
            }
        }
    }
}

/// `hostfakesplit` (zapret2): разрез по границам Host/SNI.
///
/// Порядок: сегмент до хоста (настоящий) → поддельный hostname
/// → настоящий хост (или две части при `midhost`) → поддельный hostname
/// → хвост (или две половинки в обратном порядке при `disorder_after`).
/// Подделки идут с тем же TCP-номером, что и настоящий хост.
fn build_host_fake_split(
    raw: &[u8],
    plan: &DesyncPlan,
    payload: &[u8],
    header_len: usize,
    ip_len: usize,
    ipv6: bool,
    base_seq: u32,
    base_ip_id: u16,
    opts: &HostFakeSplitPlan,
) -> Option<Vec<Vec<u8>>> {
    let (host_start, host_end) = find_host_range(payload)?;
    if host_start >= host_end || host_end > payload.len() {
        return None;
    }

    let fakehost = genhost(host_end - host_start, opts.host_template.as_deref());
    let repeats = plan.fake_repeats.max(1);
    let host_seq = base_seq.wrapping_add(host_start as u32);

    let ipid = |idx: u16| {
        if plan.ip_id_zero {
            0
        } else {
            base_ip_id.wrapping_add(idx)
        }
    };
    let real = |bytes: &[u8], seq: u32, id: u16| {
        build_segment(
            raw,
            header_len,
            ip_len,
            ipv6,
            seq,
            id,
            bytes,
            false,
            &plan.no_fooling_for_real_parts(),
        )
    };
    let fake = |id: u16| {
        build_segment(
            raw,
            header_len,
            ip_len,
            ipv6,
            host_seq,
            id,
            &fakehost,
            false,
            &plan.fooling,
        )
    };

    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut id: u16 = 0;

    if host_start > 0 {
        out.push(real(&payload[..host_start], base_seq, ipid(id)));
        id = id.wrapping_add(1);
    }
    if !opts.nofake1 {
        for _ in 0..repeats {
            out.push(fake(ipid(id)));
            id = id.wrapping_add(1);
        }
    }

    let midhost = opts
        .midhost
        .and_then(|m| resolve_split_positions(payload, &[m]).into_iter().next())
        .filter(|&mid| mid > host_start && mid < host_end);
    match midhost {
        Some(mid) => {
            out.push(real(
                &payload[host_start..mid],
                base_seq.wrapping_add(host_start as u32),
                ipid(id),
            ));
            id = id.wrapping_add(1);
            out.push(real(
                &payload[mid..host_end],
                base_seq.wrapping_add(mid as u32),
                ipid(id),
            ));
            id = id.wrapping_add(1);
        }
        None => {
            out.push(real(
                &payload[host_start..host_end],
                base_seq.wrapping_add(host_start as u32),
                ipid(id),
            ));
            id = id.wrapping_add(1);
        }
    }

    if !opts.nofake2 {
        for _ in 0..repeats {
            out.push(fake(ipid(id)));
            id = id.wrapping_add(1);
        }
    }

    let tail_start = host_end;
    let disorder = opts
        .disorder_after
        .and_then(|p| match p {
            SplitPos::Offset(usize::MAX) => Some(payload.len().saturating_sub(1)),
            other => resolve_split_positions(payload, &[other]).into_iter().next(),
        })
        .filter(|&da| da > tail_start && da < payload.len());
    match disorder {
        Some(da) => {
            out.push(real(
                &payload[da..],
                base_seq.wrapping_add(da as u32),
                ipid(id),
            ));
            id = id.wrapping_add(1);
            let _ = id;
            out.push(real(
                &payload[tail_start..da],
                base_seq.wrapping_add(tail_start as u32),
                ipid(id),
            ));
        }
        None => {
            if tail_start < payload.len() {
                let _ = id;
                out.push(real(
                    &payload[tail_start..],
                    base_seq.wrapping_add(tail_start as u32),
                    ipid(id),
                ));
            }
        }
    }
    Some(out)
}

/// SYN с данными (zapret2, `syndata`): дописывает `blob` в конец
/// SYN-пакета и применяет fooling. Пустой `blob` — 16 нулевых байт.
/// Номер последовательности не сдвигается: данные лежат на `seq+1`.
pub fn build_syndata_packet(
    raw: &[u8],
    blob: &[u8],
    fooling: &[Fooling],
) -> Result<Vec<u8>, DesyncError> {
    let packet = parse_ip(raw).map_err(DesyncError::Packet)?;
    if packet.protocol != Protocol::Tcp {
        return Err(DesyncError::Unsupported);
    }
    let tcp = packet.tcp.ok_or(DesyncError::Unsupported)?;
    if tcp.flags & 0x12 != 0x02 {
        return Err(DesyncError::Unsupported);
    }
    let ipv6 = raw[0] >> 4 == 6;
    let ip_len = if ipv6 {
        40
    } else {
        ((raw[0] & 0x0f) as usize) * 4
    };
    let tcp_hdr_len = (raw[ip_len + 12] >> 4) as usize * 4;
    let base_hdr_len = ip_len + tcp_hdr_len;
    if raw.len() < base_hdr_len {
        return Err(DesyncError::Unsupported);
    }
    let data: Vec<u8> = if blob.is_empty() {
        vec![0u8; 16]
    } else {
        blob.to_vec()
    };
    let mut with_data = Vec::with_capacity(base_hdr_len + data.len());
    with_data.extend_from_slice(&raw[..base_hdr_len]);
    with_data.extend_from_slice(&data);
    if ipv6 {
        let plen = (with_data.len() - 40) as u16;
        with_data[4..6].copy_from_slice(&plen.to_be_bytes());
    } else {
        let tlen = with_data.len() as u16;
        with_data[2..4].copy_from_slice(&tlen.to_be_bytes());
    }
    build_fake_tcp(&with_data, fooling, &[], None)
}

/// Сдвиг номера последовательности TCP на `delta` (с пересчётом суммы).
pub fn add_tcp_sequence(raw: &[u8], delta: i32) -> Result<Vec<u8>, DesyncError> {
    let packet = parse_ip(raw).map_err(DesyncError::Packet)?;
    if packet.protocol != Protocol::Tcp {
        return Err(DesyncError::Unsupported);
    }
    let tcp = packet.tcp.ok_or(DesyncError::Unsupported)?;
    let ipv6 = raw[0] >> 4 == 6;
    let ip_len = if ipv6 {
        40
    } else {
        ((raw[0] & 0x0f) as usize) * 4
    };
    let mut out = raw.to_vec();
    let seq = tcp.sequence.wrapping_add_signed(delta);
    out[ip_len + 4..ip_len + 8].copy_from_slice(&seq.to_be_bytes());
    write_checksums(&mut out, ipv6, ip_len);
    Ok(out)
}

/// Сдвиг номера подтверждения TCP на `delta` (с пересчётом суммы).
pub fn add_tcp_acknowledgment(raw: &[u8], delta: i32) -> Result<Vec<u8>, DesyncError> {
    let packet = parse_ip(raw).map_err(DesyncError::Packet)?;
    if packet.protocol != Protocol::Tcp {
        return Err(DesyncError::Unsupported);
    }
    let tcp = packet.tcp.ok_or(DesyncError::Unsupported)?;
    let ipv6 = raw[0] >> 4 == 6;
    let ip_len = if ipv6 {
        40
    } else {
        ((raw[0] & 0x0f) as usize) * 4
    };
    let mut out = raw.to_vec();
    let ack = tcp.acknowledgment.wrapping_add_signed(delta);
    out[ip_len + 8..ip_len + 12].copy_from_slice(&ack.to_be_bytes());
    write_checksums(&mut out, ipv6, ip_len);
    Ok(out)
}

/// Вставка OOB-байта в payload TCP (zapret2, `oob`) с установкой флага URG.
///
/// `insert_at` — 0-based позиция вставки в payload;
/// `urgent_pointer` — значение поля urgent pointer.
pub fn apply_oob_byte(
    raw: &[u8],
    insert_at: usize,
    byte: u8,
    urgent_pointer: u16,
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
    let tcp_hdr_len = (raw[ip_len + 12] >> 4) as usize * 4;
    let base_hdr_len = ip_len + tcp_hdr_len;
    if raw.len() < base_hdr_len || insert_at > packet.payload.len() {
        return Err(DesyncError::Unsupported);
    }
    let mut out = Vec::with_capacity(raw.len() + 1);
    out.extend_from_slice(&raw[..base_hdr_len]);
    out.extend_from_slice(&packet.payload[..insert_at]);
    out.push(byte);
    out.extend_from_slice(&packet.payload[insert_at..]);
    if ipv6 {
        let plen = (out.len() - 40) as u16;
        out[4..6].copy_from_slice(&plen.to_be_bytes());
    } else {
        let tlen = out.len() as u16;
        out[2..4].copy_from_slice(&tlen.to_be_bytes());
    }
    out[ip_len + 13] |= 0x20;
    out[ip_len + 18..ip_len + 20].copy_from_slice(&urgent_pointer.to_be_bytes());
    write_checksums(&mut out, ipv6, ip_len);
    Ok(out)
}

/// Поставить TCP-флаг (с пересчётом суммы). Для `synack`:
/// копия SYN с ACK перед настоящим SYN («TCB turnaround»).
pub fn add_tcp_flag(raw: &[u8], flag: u8) -> Result<Vec<u8>, DesyncError> {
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
    let mut out = raw.to_vec();
    out[ip_len + 13] |= flag;
    write_checksums(&mut out, ipv6, ip_len);
    Ok(out)
}

/// Разрешить позицию маркера в диапазонный резолвер `tcpseg`:
/// в отличие от `resolve_split_positions`, здесь разрешён и 0
/// (начало payload), и конец payload как граница.
pub fn resolve_range_pos(payload: &[u8], pos: &SplitPos) -> Option<usize> {
    let value = resolve_marker_offset(payload, pos)?;
    if value < 0 {
        return None;
    }
    let value = value as usize;
    (value <= payload.len()).then_some(value)
}

/// Диапазон `tcpseg`: `(from, to)` в 0-based смещениях payload.
/// `to = None` — до конца payload.
pub fn resolve_tcpseg_range(
    payload: &[u8],
    from: &SplitPos,
    to: Option<&SplitPos>,
) -> Option<(usize, usize)> {
    let start = resolve_range_pos(payload, from)?;
    let end = match to {
        Some(marker) => resolve_range_pos(payload, marker)?,
        None => payload.len(),
    };
    (start < end).then_some((start, end))
}

/// Строит дубликат-сегмент `tcpseg`: образец `seqovl` байт + кусок
/// payload `[from, to)`, seq сдвинут на `from - seqovl`.
/// Fooling применяется как у fake (`build_fake_tcp`).
pub fn build_tcpseg_packets(
    raw: &[u8],
    payload: &[u8],
    ts: &TcpSegPlan,
) -> Result<Vec<Vec<u8>>, DesyncError> {
    let Some((start, end)) = resolve_tcpseg_range(payload, &ts.from, ts.to.as_ref()) else {
        return Ok(Vec::new());
    };
    let overlap = ts.seqovl.min(MAX_SEQ_OVERLAP);
    let mut segment_payload = fill_pattern(&ts.pattern, overlap);
    segment_payload.extend_from_slice(&payload[start..end]);
    let fake = build_fake_tcp(raw, &ts.fooling, &segment_payload, None)?;
    let delta = start as i32 - overlap as i32;
    let shifted = add_tcp_sequence(&fake, delta)?;
    Ok(vec![shifted])
}

/// Снять TCP-флаг (с пересчётом суммы). Для `synack_split`.
pub fn clear_tcp_flag(raw: &[u8], flag: u8) -> Result<Vec<u8>, DesyncError> {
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
    let mut out = raw.to_vec();
    out[ip_len + 13] &= !flag;
    write_checksums(&mut out, ipv6, ip_len);
    Ok(out)
}
