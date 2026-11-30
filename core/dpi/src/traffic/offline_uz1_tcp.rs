//! Узкий офлайн-путь TCP: синтетический handshake -> признак Host/SNI ->
//! снимок выбранных доменов -> явно выбранная экспериментальная секция Uz1.
//! Model не подключён к драйверу, не отправляет и не удерживает оригиналы. Ниже
//! Accounted добавляет только их офлайн-учёт. Код принимает
//! только синтетический полный источник без потерь/offload; это не проверяется.
//! Преобразование допускается лишь когда распознанные начальные HTTP-заголовки
//! или TLS ClientHello находятся в единственном начальном payload-пакете. Это
//! не доказывает, что весь HTTP-запрос, включая тело, помещается в этот пакет.
//! Позднейшие повторы не отзывают уже выданную копию кандидата. Сегментация,
//! повторы, приоритет секций и crash не реализованы для Model. Accounted не
//! является реализацией driver drain, live stop или обработки аварий процесса.
use super::{
    application::{inspect_tcp, Evidence},
    classifier::Match,
    connections::{self, Connections},
    offline_tcp::{self, Direction, Observation},
    packet::parse_ip,
    synthetic_uz1::{self, Candidate, FakeChoice, OverlapScenario},
};
use crate::{
    flow::tracker::FlowKey,
    session_plan::SessionPlan,
    uz1_plan::{Asset, Uz1Plan},
};

/// Эксперимент задаётся вызывающим; это не правило выбора e1.
#[derive(Debug, Clone, Copy)]
pub struct Experiment {
    pub section_index: usize,
    pub fake_choice: FakeChoice,
    pub overlap: OverlapScenario,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Observed(Observation),
    /// Признак неполон, другой домен, ECH или невыбранная цель.
    NotSelected,
    /// Было больше одного payload-события или пакет не начинается после SYN.
    MultiPacketOrRetransmitted,
    /// Внутренний отказ от построения кандидата при отложенном событии.
    CandidateSuppressed,
    Candidate {
        matched_domain: String,
        evidence: Evidence,
        candidate: Candidate,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Stopped,
    Tracking(offline_tcp::Error),
    Connection(connections::Error),
    WrongFakeKind,
    Construction(synthetic_uz1::Error),
    Inconsistent,
}

pub struct Model {
    plan: SessionPlan,
    uz1: Uz1Plan,
    tcp: Connections,
    last_data_identity: Option<(FlowKey, connections::Token)>,
    stopped: bool,
}
impl Model {
    pub fn new(plan: SessionPlan, config: connections::Config) -> Result<Self, String> {
        let uz1 = plan.inspect_uz1()?;
        Ok(Self {
            plan,
            uz1,
            tcp: Connections::new(config),
            last_data_identity: None,
            stopped: false,
        })
    }
    /// Заимствует исходные байты: вызывающий сохраняет право владения и обязан
    /// сам учитывать их. Никаких callback, возврата оригинала или send здесь нет.
    pub fn observe<'a>(
        &mut self,
        raw: &[u8],
        direction: Direction,
        now: u64,
        experiment: Experiment,
        assets: impl Fn(Asset) -> Option<&'a [u8]>,
    ) -> Result<Outcome, Error> {
        self.observe_inner(raw, direction, now, experiment, assets, true)
    }
    fn observe_inner<'a>(
        &mut self,
        raw: &[u8],
        direction: Direction,
        now: u64,
        experiment: Experiment,
        assets: impl Fn(Asset) -> Option<&'a [u8]>,
        allow_candidate: bool,
    ) -> Result<Outcome, Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        self.last_data_identity = None;
        let observation =
            offline_tcp::observe(&mut self.tcp, raw, direction, now).map_err(Error::Tracking)?;
        let Observation::Candidate {
            key,
            token,
            evidence,
        } = &observation
        else {
            return Ok(Outcome::Observed(observation));
        };
        self.last_data_identity = Some((key.clone(), *token));
        let parsed = parse_ip(raw).map_err(|_| Error::Inconsistent)?;
        let tcp = parsed.tcp.ok_or(Error::Inconsistent)?;
        if !self
            .tcp
            .is_first_single_payload(key, *token, tcp.sequence, now)
            .map_err(Error::Connection)?
        {
            return Ok(Outcome::MultiPacketOrRetransmitted);
        }
        // Не использовать собранный из нескольких пакетов признак для
        // преобразования только последнего. Сам текущий пакет обязан целиком
        // давать тот же распознанный признак, что и начало потока.
        if inspect_tcp(parsed.payload, true) != *evidence {
            return Ok(Outcome::NotSelected);
        }
        let matched = self
            .plan
            .offline_tcp_candidate(&mut self.tcp, key, *token, now)
            .map_err(Error::Connection)?;
        let Match::Domain(matched_domain) = matched else {
            return Ok(Outcome::NotSelected);
        };
        if !allow_candidate {
            return Ok(Outcome::CandidateSuppressed);
        }
        let right_kind = matches!(
            (evidence, experiment.fake_choice),
            (
                Evidence::HttpHost(_),
                FakeChoice::Http(_) | FakeChoice::HttpCycleFrom(_)
            ) | (
                Evidence::TlsServerName(_),
                FakeChoice::Tls(_) | FakeChoice::TlsCycleFrom(_)
            )
        );
        if !right_kind {
            return Err(Error::WrongFakeKind);
        }
        let candidate = synthetic_uz1::tcp_candidate(
            &self.uz1,
            experiment.section_index,
            raw,
            experiment.fake_choice,
            experiment.overlap,
            assets,
        )
        .map_err(Error::Construction)?;
        Ok(Outcome::Candidate {
            matched_domain,
            evidence: evidence.clone(),
            candidate,
        })
    }
    /// Необратимая остановка офлайн-наблюдения; оригиналы сюда не передавались.
    pub fn stop(&mut self) {
        self.stopped = true;
        self.tcp.invalidate();
    }
    /// Вызывающий сообщает о пропуске событий: старое состояние больше ненадёжно.
    pub fn note_loss(&mut self) {
        self.tcp.invalidate();
    }
}

// Учебный учёт и ограниченный эксперимент с группами TCP, без драйверной
// очереди и без сетевого I/O. Склейка фрагментов не подтверждена для e1.
use super::offline_uz1_accounting::{
    MockBatchReport, MockFailure, MockReservation, MockStepResult, MockStopHandle,
};
use crate::capture::original_ledger::{self as ledger, GroupTicket, Ledger, Packet, Ticket, Token};
use std::{
    collections::{BTreeMap, VecDeque},
    panic::{catch_unwind, AssertUnwindSafe},
};

#[derive(Debug)]
pub enum AccountedSetupError {
    Plan(String),
    Ledger(ledger::Error),
    InvalidQueueAge,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountedError {
    Unavailable,
    Model(Error),
    ModelPanic,
    Ledger(ledger::Error),
    Prepared,
    NotPrepared,
    BadBatchTicket,
    Deferred,
    ClockWentBackwards,
    /// Сохранённые признаки кандидата больше не совпадают с TCP-моделью.
    CandidateOutdated,
    Busy,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeError {
    Unavailable,
    Busy,
    ClockWentBackwards,
    Expired { token: Token },
    Processing { token: Token, error: AccountedError },
}
#[derive(Debug)]
pub enum AccountedInputError<M> {
    /// Учёт не принял пакет; он возвращён вызывающему без изменения.
    Rejected(ledger::Rejected<M>),
    /// Пакет принят и остаётся в учёте как Held для последующего разбора.
    Processing { token: Token, error: AccountedError },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountedOutcome {
    Observed {
        token: Token,
        observation: Observation,
    },
    NotSelected {
        token: Token,
    },
    MultiPacketOrRetransmitted {
        token: Token,
    },
    /// Пакет принят в очередь без разбора. Неначатый кандидат отозван;
    /// revoked — token кандидата или первый token группы, не список оригиналов.
    Deferred {
        token: Token,
        revoked: Option<Token>,
    },
    /// Кандидат отложенного пакета не используется из-за задержки.
    DeferredCandidateNotUsed {
        token: Token,
    },
    /// Кандидат не сохранён: есть более ранние неразрешённые записи.
    BlockedByOutstanding {
        token: Token,
    },
    Prepared {
        token: Token,
        matched_domain: String,
        evidence: Evidence,
        parts: usize,
    },
    /// Stop пришёл во время обработки: оригинал Held, кандидат отозван.
    /// Разбор уже мог выполняться; это не сообщение о приёме из drain.
    StopDuringObservation {
        token: Token,
    },
    /// Поздний пакет после stop учтён, но не разбирался и не модифицировался.
    Draining {
        token: Token,
    },
}

#[derive(Debug, Clone, Copy)]
struct DeferredPacket {
    token: Token,
    direction: Direction,
    event_time: u64,
    experiment: Experiment,
}

/// Только тип учебной части; не является сетевым действием или правилом e1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpMockPartKind {
    Fake,
    Segment,
}
/// Метаданные драйвера для fake/split не определены и здесь не выдаются.
pub struct TcpMockView<'a> {
    pub index: usize,
    pub kind: TcpMockPartKind,
    pub bytes: &'a [u8],
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpMockError {
    InvalidPlan,
    Single(AccountedError),
    Group(GroupError),
}

// План содержит все части ровно по одному разу. Он НЕ содержит исходные
// пакеты дополнительно: части Segment — только учебная замена оригиналов.
fn valid_mock_plan(candidate: &Candidate, plan: &[usize]) -> bool {
    if candidate.parts.is_empty() || plan.len() != candidate.parts.len() {
        return false;
    }
    let mut seen = vec![false; candidate.parts.len()];
    for &index in plan {
        let Some(entry) = seen.get_mut(index) else {
            return false;
        };
        if *entry {
            return false;
        }
        *entry = true;
    }
    true
}

// Callback должен быть офлайн, но Rust не запрещает ему сторонний I/O. Ловится
// только unwind callback; panic=abort и паники вне callback не обрабатываются.
fn run_tcp_mock_parts(
    candidate: &Candidate,
    plan: &[usize],
    stop: &MockStopHandle,
    mock: &mut impl FnMut(TcpMockView<'_>) -> MockStepResult,
) -> MockBatchReport {
    let mut report = MockBatchReport {
        attempted: 0,
        applied: 0,
        failure: None,
        stop_observed: false,
    };
    for (step, &index) in plan.iter().enumerate() {
        let (kind, bytes) = match &candidate.parts[index] {
            synthetic_uz1::Part::Fake(part) => (TcpMockPartKind::Fake, part.bytes()),
            synthetic_uz1::Part::Segment(part) => (TcpMockPartKind::Segment, part.bytes()),
        };
        report.attempted += 1;
        let result = catch_unwind(AssertUnwindSafe(|| {
            mock(TcpMockView { index, kind, bytes })
        }));
        let failure = match result {
            Ok(MockStepResult::Applied) => {
                report.applied += 1;
                None
            }
            Ok(MockStepResult::Error) => Some(MockFailure::Error),
            Ok(MockStepResult::Partial) => Some(MockFailure::Partial),
            Ok(MockStepResult::Unknown) => Some(MockFailure::Unknown),
            Err(_) => Some(MockFailure::Panic),
        };
        report.stop_observed |= stop.is_stop_requested();
        if let Some(failure) = failure {
            report.failure = Some((step, failure));
            break;
        }
    }
    report.stop_observed |= stop.is_stop_requested();
    report
}
fn mock_result(report: &MockBatchReport) -> ledger::ResultKind {
    match report.failure {
        None => ledger::ResultKind::Accepted,
        Some((_, MockFailure::Error)) => ledger::ResultKind::Error,
        Some((_, MockFailure::Partial)) => ledger::ResultKind::Partial,
        Some(_) => ledger::ResultKind::Unknown,
    }
}

struct SinglePrepared {
    candidate: Candidate,
    identity: (FlowKey, connections::Token),
    sequence: u32,
    evidence: Evidence,
    matched_domain: String,
}

/// Владеет оригиналами и кандидатами. Успех mock — сообщение вызывающего,
/// не доказательство I/O или доставки. Callback assets обязан быть офлайн.
/// Ограничения ledger касаются только capacity оригиналов, не TCP-префиксов,
/// metadata, шаблонов, кандидата, временных копий или памяти всего процесса.
/// Методы требуют &mut; только request_stop через MockStopHandle конкурентен.
/// Он атомарно упорядочен с резервированием пачки, но не вызывает stop сам.
/// При Drop и panic=abort оригиналы НЕ возвращаются и не восстанавливаются.
pub struct Accounted<M> {
    model: Model,
    ledger: Ledger<M>,
    prepared: BTreeMap<Token, SinglePrepared>,
    prepared_group: Option<GroupPrepared>,
    active_group: Option<GroupTicket>,
    // Идентичность tracking-экземпляра, не только повторно используемая пятёрка.
    payload_groups: BTreeMap<(FlowKey, connections::Token), Vec<Token>>,
    deferred: VecDeque<DeferredPacket>,
    max_queue_age: u64,
    last_clock: Option<u64>,
    mock_stop: MockStopHandle,
    active_reservation: Option<MockReservation>,
    active_batch: Option<(Token, Ticket)>,
    active_return: Option<Ticket>,
    stopped: bool,
    failed: bool,
}
impl<M> Accounted<M> {
    pub fn new(
        plan: SessionPlan,
        config: connections::Config,
        max_packets: usize,
        max_capacity: usize,
        max_queue_age: u64,
    ) -> Result<Self, AccountedSetupError> {
        if max_queue_age == 0 {
            return Err(AccountedSetupError::InvalidQueueAge);
        }
        let model = Model::new(plan, config).map_err(AccountedSetupError::Plan)?;
        let ledger = Ledger::new(max_packets, max_capacity).map_err(AccountedSetupError::Ledger)?;
        Ok(Self {
            model,
            ledger,
            prepared: BTreeMap::new(),
            prepared_group: None,
            active_group: None,
            payload_groups: BTreeMap::new(),
            deferred: VecDeque::new(),
            max_queue_age,
            last_clock: None,
            mock_stop: MockStopHandle::new(),
            active_reservation: None,
            active_batch: None,
            active_return: None,
            stopped: false,
            failed: false,
        })
    }
    fn fail(&mut self) {
        self.failed = true;
        self.ledger.note_loss();
        self.model.note_loss();
    }
    /// Вызывающий сообщает о пропуске или ненадёжности источника. Необратимо
    /// запрещает новые операции и приём в ledger, но не прерывает уже начатую
    /// mock-операцию: её правильный ticket по-прежнему можно завершить. Held и
    /// очередь сохраняются, неначатые кандидаты нельзя запустить. Явный stop
    /// отзывает такие кандидаты и разрешает разбор Held при отсутствии активных
    /// или неопределённых операций. Потерянное событие этот метод не восстанавливает.
    /// Сигнал синхронный, требует &mut и не обнаруживает потери автоматически;
    /// не является остановкой WinDivert или гарантией доставки/восстановления.
    pub fn note_loss(&mut self) {
        self.fail();
    }
    /// Времена события и resume_now — монотонные значения одного источника.
    /// При подготовленной/активной операции и при непустой очереди пакет
    /// сначала поступает в ledger, затем ожидает обработки в FIFO. Приём
    /// нового пакета отзывает неначатый кандидат, но не активную операцию.
    /// Разбор выполняет только вызывающий через resume_next; это не I/O.
    pub fn observe<'a>(
        &mut self,
        packet: Packet<M>,
        direction: Direction,
        now: u64,
        experiment: Experiment,
        assets: impl Fn(Asset) -> Option<&'a [u8]>,
    ) -> Result<AccountedOutcome, AccountedInputError<M>> {
        self.sync_stop();
        let token = match self.ledger.receive(packet) {
            Ok(token) => token,
            Err(error) => {
                self.fail();
                return Err(AccountedInputError::Rejected(error));
            }
        };
        if self.stopped {
            return Ok(AccountedOutcome::Draining { token });
        }
        if self.failed {
            return Err(AccountedInputError::Processing {
                token,
                error: AccountedError::Unavailable,
            });
        }
        if self.last_clock.is_some_and(|last| now < last) {
            self.fail();
            return Err(AccountedInputError::Processing {
                token,
                error: AccountedError::ClockWentBackwards,
            });
        }
        self.last_clock = Some(now);
        let snapshot = self.ledger.snapshot();
        if !self.prepared.is_empty()
            || self.prepared_group.is_some()
            || snapshot.returning != 0
            || snapshot.batch != 0
            || !self.deferred.is_empty()
        {
            let revoked = if self.active_batch.is_none() && self.active_group.is_none() {
                let id = self.prepared.keys().next().copied().or_else(|| {
                    self.prepared_group
                        .as_ref()
                        .and_then(|g| g.originals.first().copied())
                });
                self.prepared.clear();
                self.prepared_group = None;
                id
            } else {
                None
            };
            self.deferred.push_back(DeferredPacket {
                token,
                direction,
                event_time: now,
                experiment,
            });
            return Ok(AccountedOutcome::Deferred { token, revoked });
        }
        match self.process_held(token, direction, now, experiment, assets, false, now) {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                self.fail();
                Err(AccountedInputError::Processing { token, error })
            }
        }
    }
    /// Разбирает только голову очереди, сохраняя её исходное время и порядок.
    /// До конца очереди внутренняя TCP-модель использует времена событий; при
    /// опустошении делается sweep на resume_now. Для отложенного пакета
    /// кандидат не строится: его актуальность по отношению к уже
    /// ожидающим и реальному трафику не доказана. Шаблоны не запрашиваются.
    pub fn resume_next(
        &mut self,
        resume_now: u64,
    ) -> Result<Option<AccountedOutcome>, ResumeError> {
        self.sync_stop();
        if self.stopped || self.failed {
            return Err(ResumeError::Unavailable);
        }
        if self.last_clock.is_some_and(|last| resume_now < last) {
            self.fail();
            return Err(ResumeError::ClockWentBackwards);
        }
        self.last_clock = Some(resume_now);
        let snapshot = self.ledger.snapshot();
        if !self.prepared.is_empty()
            || self.prepared_group.is_some()
            || snapshot.returning != 0
            || snapshot.batch != 0
        {
            return Err(ResumeError::Busy);
        }
        let Some(front) = self.deferred.front().copied() else {
            return Ok(None);
        };
        if resume_now - front.event_time > self.max_queue_age {
            self.fail();
            return Err(ResumeError::Expired { token: front.token });
        }
        let item = self.deferred.pop_front().expect("проверено выше");
        match self.process_held(
            item.token,
            item.direction,
            item.event_time,
            item.experiment,
            |_| None,
            true,
            resume_now,
        ) {
            Ok(outcome) => Ok(Some(outcome)),
            Err(error) => {
                self.fail();
                Err(ResumeError::Processing {
                    token: item.token,
                    error,
                })
            }
        }
    }
    fn process_held<'a>(
        &mut self,
        token: Token,
        direction: Direction,
        event_time: u64,
        experiment: Experiment,
        assets: impl Fn(Asset) -> Option<&'a [u8]>,
        was_deferred: bool,
        resume_now: u64,
    ) -> Result<AccountedOutcome, AccountedError> {
        let prior_or_queued_held = self.ledger.snapshot().held != 1;
        let result = {
            let packet = self.ledger.held(token).map_err(AccountedError::Ledger)?;
            catch_unwind(AssertUnwindSafe(|| {
                self.model.observe_inner(
                    packet.bytes(),
                    direction,
                    event_time,
                    experiment,
                    assets,
                    !was_deferred && !prior_or_queued_held,
                )
            }))
        };
        let outcome = match result {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => return Err(AccountedError::Model(error)),
            Err(_) => return Err(AccountedError::ModelPanic),
        };
        if self.mock_stop.is_stop_requested() {
            self.stop();
            return Ok(AccountedOutcome::StopDuringObservation { token });
        }
        if was_deferred && self.deferred.is_empty() {
            // Только после последнего отложенного события, иначе следующие
            // исходные event_time стали бы меньше времени модели.
            self.model
                .tcp
                .sweep(resume_now)
                .map_err(|e| AccountedError::Model(Error::Connection(e)))?;
        }
        if matches!(
            outcome,
            Outcome::NotSelected
                | Outcome::MultiPacketOrRetransmitted
                | Outcome::CandidateSuppressed
        ) {
            let identity = self
                .model
                .last_data_identity
                .clone()
                .ok_or(AccountedError::Model(Error::Inconsistent))?;
            self.payload_groups.entry(identity).or_default().push(token);
        }
        Ok(match outcome {
            Outcome::Observed(observation) => AccountedOutcome::Observed { token, observation },
            Outcome::NotSelected => AccountedOutcome::NotSelected { token },
            Outcome::MultiPacketOrRetransmitted => {
                AccountedOutcome::MultiPacketOrRetransmitted { token }
            }
            Outcome::CandidateSuppressed => {
                if was_deferred {
                    AccountedOutcome::DeferredCandidateNotUsed { token }
                } else {
                    AccountedOutcome::BlockedByOutstanding { token }
                }
            }
            Outcome::Candidate {
                matched_domain,
                evidence,
                candidate,
            } => {
                let parts = candidate.parts.len();
                let identity = self
                    .model
                    .last_data_identity
                    .clone()
                    .ok_or(AccountedError::Model(Error::Inconsistent))?;
                let original = self.ledger.held(token).map_err(AccountedError::Ledger)?;
                let sequence = parse_ip(original.bytes())
                    .map_err(|_| AccountedError::Model(Error::Inconsistent))?
                    .tcp
                    .ok_or(AccountedError::Model(Error::Inconsistent))?
                    .sequence;
                self.prepared.insert(
                    token,
                    SinglePrepared {
                        candidate,
                        identity,
                        sequence,
                        evidence: evidence.clone(),
                        matched_domain: matched_domain.clone(),
                    },
                );
                AccountedOutcome::Prepared {
                    token,
                    matched_domain,
                    evidence,
                    parts,
                }
            }
        })
    }
    pub fn snapshot(&self) -> ledger::Snapshot {
        self.ledger.snapshot()
    }
    pub fn held(&self, token: Token) -> Result<&Packet<M>, ledger::Error> {
        self.ledger.held(token)
    }
    pub fn held_tokens(&self) -> Vec<Token> {
        self.ledger.held_tokens()
    }
    /// Идентификаторы ещё не разобранных записей в порядке поступления.
    pub fn deferred_tokens(&self) -> Vec<Token> {
        self.deferred.iter().map(|item| item.token).collect()
    }
    fn remove_deferred(&mut self, token: Token) {
        self.deferred.retain(|item| item.token != token);
    }
    pub fn accounted(&self) -> bool {
        self.ledger.accounted()
    }
    /// Только удерживаемые payload-записи по tracking-экземплярам; порядок
    /// внутри группы — порядок наблюдения, между группами не задан. Это не
    /// полный набор пакетов соединения, не план возврата и не разрешение I/O.
    pub fn held_payload_groups(&self) -> Vec<Vec<Token>> {
        self.payload_groups.values().cloned().collect()
    }
    fn ungroup(&mut self, token: Token) {
        self.payload_groups.retain(|_, group| {
            group.retain(|item| *item != token);
            !group.is_empty()
        });
    }
    /// Только сигнал стопа для этой модели, не завершение обработки.
    pub fn mock_stop_handle(&self) -> MockStopHandle {
        self.mock_stop.clone()
    }
    fn sync_stop(&mut self) {
        if self.mock_stop.is_stop_requested() && !self.stopped {
            self.stop();
        }
    }
    /// Отзыв неначатого кандидата оставляет оригинал Held.
    pub fn decline(&mut self, token: Token) -> Result<(), AccountedError> {
        self.sync_stop();
        if self.failed || self.stopped {
            return Err(AccountedError::Unavailable);
        }
        if self.active_batch.is_some_and(|(active, _)| active == token) {
            return Err(AccountedError::Prepared);
        }
        self.prepared
            .remove(&token)
            .ok_or(AccountedError::NotPrepared)?;
        Ok(())
    }
    /// Явный mock возврата, после decline или если кандидат не был создан.
    pub fn begin_return(&mut self, token: Token) -> Result<Ticket, AccountedError> {
        self.sync_stop();
        if self.prepared.contains_key(&token)
            || self
                .prepared_group
                .as_ref()
                .is_some_and(|group| group.originals.contains(&token))
        {
            return Err(AccountedError::Prepared);
        }
        if !self.stopped && self.deferred.iter().any(|item| item.token == token) {
            return Err(AccountedError::Deferred);
        }
        let result = self
            .ledger
            .begin_return(token)
            .map_err(AccountedError::Ledger);
        if self.ledger.snapshot().fault {
            self.fail();
        }
        let ticket = result?;
        self.ungroup(token);
        self.remove_deferred(token);
        self.active_return = Some(ticket);
        Ok(ticket)
    }
    pub fn active_return(&self, ticket: Ticket) -> Result<&Packet<M>, ledger::Error> {
        if self.active_return != Some(ticket) {
            return Err(ledger::Error::BadTicket);
        }
        self.ledger.active_packet(ticket)
    }
    pub fn finish_return(
        &mut self,
        ticket: Ticket,
        result: ledger::ResultKind,
    ) -> Result<(), ledger::Error> {
        if self.active_return != Some(ticket) {
            self.fail();
            return Err(ledger::Error::BadTicket);
        }
        let outcome = self.ledger.finish(ticket, result);
        if outcome.is_ok() {
            self.active_return = None;
        }
        if self.ledger.snapshot().fault {
            self.fail();
        }
        self.sync_stop();
        outcome
    }
    /// Повторно проверяет экземпляр, единственное начальное payload-событие,
    /// распознанный признак и снимок цели на переданном монотонном времени.
    /// Просроченный/несовпавший кандидат отзывается, оригинал остаётся Held.
    /// Помечает оригинал ДО mock-действий; актуальность часов, полнота и
    /// подлинность источника не проверяются. Не подтверждает доставку и не
    /// ограничивает время между этим вызовом и действиями вызывающего кода.
    pub fn begin_batch(&mut self, token: Token, now: u64) -> Result<Ticket, AccountedError> {
        self.sync_stop();
        if self.failed || self.stopped {
            return Err(AccountedError::Unavailable);
        }
        if self.last_clock.is_some_and(|last| now < last) {
            self.fail();
            return Err(AccountedError::ClockWentBackwards);
        }
        self.last_clock = Some(now);
        if self.active_batch.is_some() || self.active_group.is_some() {
            return Err(AccountedError::Busy);
        }
        let Some(prepared) = self.prepared.get(&token) else {
            return Err(AccountedError::NotPrepared);
        };
        let (key, tracking_token) = prepared.identity.clone();
        let sequence = prepared.sequence;
        let expected_evidence = prepared.evidence.clone();
        let expected_domain = prepared.matched_domain.clone();
        let checked = (|| {
            let tcp = &mut self.model.tcp;
            if !tcp
                .is_first_single_payload(&key, tracking_token, sequence, now)
                .map_err(|e| AccountedError::Model(Error::Connection(e)))?
            {
                return Err(AccountedError::CandidateOutdated);
            }
            let evidence = tcp
                .evidence(&key, tracking_token, now)
                .map_err(|e| AccountedError::Model(Error::Connection(e)))?;
            if evidence != expected_evidence {
                return Err(AccountedError::CandidateOutdated);
            }
            match self
                .model
                .plan
                .offline_tcp_candidate(tcp, &key, tracking_token, now)
                .map_err(|e| AccountedError::Model(Error::Connection(e)))?
            {
                Match::Domain(domain) if domain == expected_domain => Ok(()),
                _ => Err(AccountedError::CandidateOutdated),
            }
        })();
        if let Err(error) = checked {
            self.prepared.remove(&token);
            self.sync_stop();
            return Err(error);
        }
        // Победивший CAS — условное начало, даже до ledger.begin_batch.
        let reservation = match self.mock_stop.reserve() {
            Ok(reservation) => reservation,
            Err(_) => {
                self.sync_stop();
                return Err(AccountedError::Unavailable);
            }
        };
        let result = self
            .ledger
            .begin_batch(token)
            .map_err(AccountedError::Ledger);
        if self.ledger.snapshot().fault {
            self.fail();
        }
        let ticket = match result {
            Ok(ticket) => ticket,
            Err(error) => {
                drop(reservation);
                self.sync_stop();
                return Err(error);
            }
        };
        self.active_reservation = Some(reservation);
        self.active_batch = Some((token, ticket));
        Ok(ticket)
    }
    /// Кандидат хранится внутри связки; его просмотр не разрешает сетевой I/O.
    pub fn active_batch(&self, ticket: Ticket) -> Result<(&Packet<M>, &Candidate), AccountedError> {
        let Some((token, active)) = self.active_batch else {
            return Err(AccountedError::BadBatchTicket);
        };
        if active != ticket {
            return Err(AccountedError::BadBatchTicket);
        }
        let original = self
            .ledger
            .active_packet(ticket)
            .map_err(AccountedError::Ledger)?;
        let candidate = &self
            .prepared
            .get(&token)
            .ok_or(AccountedError::NotPrepared)?
            .candidate;
        Ok((original, candidate))
    }
    /// Результат относится к целой учебной пачке, не доказывает доставку.
    /// Ошибка/частичность/неизвестность сохраняют оригинал Uncertain без повтора.
    pub fn finish_batch(
        &mut self,
        ticket: Ticket,
        result: ledger::ResultKind,
    ) -> Result<(), AccountedError> {
        let Some((token, active)) = self.active_batch else {
            self.fail();
            return Err(AccountedError::BadBatchTicket);
        };
        if active != ticket {
            self.fail();
            return Err(AccountedError::BadBatchTicket);
        }
        let outcome = self
            .ledger
            .finish(ticket, result)
            .map_err(AccountedError::Ledger);
        if outcome.is_ok() {
            self.active_batch = None;
            self.prepared.remove(&token);
            self.active_reservation = None;
        }
        if self.ledger.snapshot().fault {
            self.fail();
        }
        self.sync_stop();
        outcome
    }
    /// Пошаговая заглушка для одиночного кандидата. `plan` — индексы всех
    /// fake/split частей ровно по одному разу, в выбранном вызывающим порядке;
    /// оригинал не добавляется повторно. Перед началом повторно проверяются
    /// время, цель и состояние, а stop упорядочен с резервированием. Ошибка,
    /// Partial, Unknown или unwind callback помечают оригинал Uncertain.
    /// Stop после начала не прерывает действия; callback обязан быть офлайн,
    /// но это технически не обеспечено. Нет метаданных для fake/split и нет
    /// доказательства e1, сетевой отправки, доставки или живого fallback.
    pub fn run_mock_single(
        &mut self,
        token: Token,
        now: u64,
        plan: &[usize],
        mut mock: impl FnMut(TcpMockView<'_>) -> MockStepResult,
    ) -> Result<MockBatchReport, TcpMockError> {
        self.sync_stop();
        if self.stopped || self.failed {
            return Err(TcpMockError::Single(AccountedError::Unavailable));
        }
        if self.active_batch.is_some()
            || self.active_group.is_some()
            || self.active_return.is_some()
        {
            return Err(TcpMockError::Single(AccountedError::Busy));
        }
        let candidate = &self
            .prepared
            .get(&token)
            .ok_or(TcpMockError::Single(AccountedError::NotPrepared))?
            .candidate;
        if !valid_mock_plan(candidate, plan) {
            return Err(TcpMockError::InvalidPlan);
        }
        let ticket = self.begin_batch(token, now).map_err(TcpMockError::Single)?;
        let report = match self.active_batch(ticket) {
            Ok((_, candidate)) => run_tcp_mock_parts(candidate, plan, &self.mock_stop, &mut mock),
            Err(error) => {
                self.fail();
                let _ = self.finish_batch(ticket, ledger::ResultKind::Unknown);
                return Err(TcpMockError::Single(error));
            }
        };
        self.finish_batch(ticket, mock_result(&report))
            .map_err(TcpMockError::Single)?;
        Ok(MockBatchReport {
            stop_observed: report.stop_observed || self.stopped,
            ..report
        })
    }
    /// Подготовка учебного кандидата по ВСЕМ удержанным payload-сегментам
    /// одного TCP-экземпляра. Только непрерывный порядок без повторов,
    /// без options либо с одинаковыми Timestamp+NOP/EOL во всех сегментах;
    /// максимум 32 оригинала и 16 KiB payload. Согласование TS на handshake,
    /// PAWS и приём фейка здесь не подтверждаются. Ни одна часть не отправляется;
    /// способ склейки — гипотеза, не проверенное правило e1.
    pub fn prepare_fragment_group<'a>(
        &mut self,
        tokens: &[Token],
        now: u64,
        experiment: Experiment,
        assets: impl Fn(Asset) -> Option<&'a [u8]>,
    ) -> Result<GroupPreparedInfo, GroupError> {
        self.sync_stop();
        if self.stopped || self.failed {
            return Err(GroupError::Unavailable);
        }
        if self.last_clock.is_some_and(|last| now < last) {
            self.fail();
            return Err(GroupError::ClockWentBackwards);
        }
        self.last_clock = Some(now);
        let snapshot = self.ledger.snapshot();
        if !self.prepared.is_empty()
            || self.prepared_group.is_some()
            || !self.deferred.is_empty()
            || snapshot.returning != 0
            || snapshot.batch != 0
            || snapshot.uncertain != 0
        {
            return Err(GroupError::Busy);
        }
        if !(2..=32).contains(&tokens.len()) || snapshot.held != tokens.len() {
            return Err(GroupError::InvalidGroup);
        }
        let Some(identity) = self
            .payload_groups
            .iter()
            .find_map(|(id, ids)| (ids.as_slice() == tokens).then_some(id.clone()))
        else {
            return Err(GroupError::InvalidGroup);
        };
        if experiment.overlap != OverlapScenario::WithoutOverlap {
            return Err(GroupError::OverlapUnsupported);
        }
        let packets = tokens
            .iter()
            .map(|t| self.ledger.held(*t).map(|p| p.bytes()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(GroupError::Ledger)?;
        let merged = join_synthetic_packets(&packets)?;
        let parsed = parse_ip(&merged).map_err(|_| GroupError::InvalidShape)?;
        let seq = parsed.tcp.ok_or(GroupError::InvalidShape)?.sequence;
        let (key, tracking_token) = identity;
        if !self
            .model
            .tcp
            .is_exact_initial_payload_history(&key, tracking_token, seq, tokens.len(), now)
            .map_err(GroupError::Tracking)?
        {
            return Err(GroupError::InvalidGroup);
        }
        let evidence = self
            .model
            .tcp
            .evidence(&key, tracking_token, now)
            .map_err(GroupError::Tracking)?;
        if inspect_tcp(parsed.payload, true) != evidence {
            return Err(GroupError::NotSelected);
        }
        let Match::Domain(matched_domain) = self
            .model
            .plan
            .offline_tcp_candidate(&mut self.model.tcp, &key, tracking_token, now)
            .map_err(GroupError::Tracking)?
        else {
            return Err(GroupError::NotSelected);
        };
        let right_kind = matches!(
            (&evidence, experiment.fake_choice),
            (
                Evidence::HttpHost(_),
                FakeChoice::Http(_) | FakeChoice::HttpCycleFrom(_)
            ) | (
                Evidence::TlsServerName(_),
                FakeChoice::Tls(_) | FakeChoice::TlsCycleFrom(_)
            )
        );
        if !right_kind {
            return Err(GroupError::WrongFakeKind);
        }
        let candidate = match catch_unwind(AssertUnwindSafe(|| {
            synthetic_uz1::tcp_candidate(
                &self.model.uz1,
                experiment.section_index,
                &merged,
                experiment.fake_choice,
                experiment.overlap,
                assets,
            )
        })) {
            Ok(Ok(candidate)) => candidate,
            Ok(Err(error)) => return Err(GroupError::Construction(error)),
            Err(_) => {
                self.fail();
                return Err(GroupError::AssetPanic);
            }
        };
        if self.mock_stop.is_stop_requested() {
            self.stop();
            return Err(GroupError::Unavailable);
        }
        let info = GroupPreparedInfo {
            anchor: tokens[0],
            originals: tokens.to_vec(),
            matched_domain,
            evidence,
            parts: candidate.parts.len(),
        };
        self.prepared_group = Some(GroupPrepared {
            originals: tokens.to_vec(),
            candidate,
            identity: (key, tracking_token),
            evidence: info.evidence.clone(),
            matched_domain: info.matched_domain.clone(),
        });
        Ok(info)
    }
    /// Отозвать неначатую учебную группу, оставив каждый оригинал Held.
    pub fn decline_fragment_group(&mut self, anchor: Token) -> Result<(), GroupError> {
        self.sync_stop();
        if self.failed || self.stopped {
            return Err(GroupError::Unavailable);
        }
        if self.active_group.is_some() {
            return Err(GroupError::Busy);
        }
        if !self
            .prepared_group
            .as_ref()
            .is_some_and(|g| g.originals.first() == Some(&anchor))
        {
            return Err(GroupError::InvalidGroup);
        }
        self.prepared_group = None;
        Ok(())
    }
    /// Повторно проверить наблюдение на переданном времени и атомарно
    /// отметить каждый оригинал до mock-результата всей пачки. Достоверность
    /// часов и источника пакетов вызывающим не подтверждается.
    pub fn begin_fragment_group(
        &mut self,
        anchor: Token,
        now: u64,
    ) -> Result<GroupTicket, GroupError> {
        self.sync_stop();
        if self.failed || self.stopped {
            return Err(GroupError::Unavailable);
        }
        if self.active_group.is_some() {
            return Err(GroupError::Busy);
        }
        if self.last_clock.is_some_and(|last| now < last) {
            self.fail();
            return Err(GroupError::ClockWentBackwards);
        }
        self.last_clock = Some(now);
        let Some(group) = self.prepared_group.as_ref() else {
            return Err(GroupError::InvalidGroup);
        };
        if group.originals.first() != Some(&anchor) {
            return Err(GroupError::InvalidGroup);
        }
        let ids = group.originals.clone();
        let (key, connection_token) = group.identity.clone();
        let expected_evidence = group.evidence.clone();
        let expected_domain = group.matched_domain.clone();
        let checked = self
            .model
            .tcp
            .evidence(&key, connection_token, now)
            .map_err(GroupError::Tracking)
            .and_then(|evidence| {
                if evidence != expected_evidence {
                    return Err(GroupError::NotSelected);
                }
                match self
                    .model
                    .plan
                    .offline_tcp_candidate(&mut self.model.tcp, &key, connection_token, now)
                    .map_err(GroupError::Tracking)?
                {
                    Match::Domain(domain) if domain == expected_domain => Ok(()),
                    _ => Err(GroupError::NotSelected),
                }
            });
        if let Err(error) = checked {
            self.prepared_group = None; // Истёкший кандидат не остаётся заблокированным.
            self.sync_stop();
            return Err(error);
        }
        // Владелец обязан передать актуальное монотонное время; это не проверка ОС.
        let reservation = match self.mock_stop.reserve() {
            Ok(reservation) => reservation,
            Err(_) => {
                self.sync_stop();
                return Err(GroupError::Unavailable);
            }
        };
        let result = self.ledger.begin_group(&ids).map_err(GroupError::Ledger);
        if self.ledger.snapshot().fault {
            self.fail();
        }
        let ticket = match result {
            Ok(ticket) => ticket,
            Err(error) => {
                drop(reservation);
                self.sync_stop();
                return Err(error);
            }
        };
        for token in ids {
            self.ungroup(token);
        }
        self.active_reservation = Some(reservation);
        self.active_group = Some(ticket);
        Ok(ticket)
    }
    pub fn active_fragment_candidate(&self, ticket: GroupTicket) -> Result<&Candidate, GroupError> {
        if self.active_group != Some(ticket) {
            return Err(GroupError::BadTicket);
        }
        self.prepared_group
            .as_ref()
            .map(|g| &g.candidate)
            .ok_or(GroupError::InvalidGroup)
    }
    pub fn active_fragment_original(
        &self,
        ticket: GroupTicket,
        token: Token,
    ) -> Result<&Packet<M>, ledger::Error> {
        self.ledger.group_packet(ticket, token)
    }
    /// Mock-результат всех действий целиком; не подтверждение доставки.
    pub fn finish_fragment_group(
        &mut self,
        ticket: GroupTicket,
        result: ledger::ResultKind,
    ) -> Result<(), GroupError> {
        if self.active_group != Some(ticket) {
            self.fail();
            return Err(GroupError::BadTicket);
        }
        let outcome = self
            .ledger
            .finish_group(ticket, result)
            .map_err(GroupError::Ledger);
        if outcome.is_ok() {
            self.active_group = None;
            self.prepared_group = None;
            self.active_reservation = None;
        }
        if self.ledger.snapshot().fault {
            self.fail();
        }
        self.sync_stop();
        outcome
    }
    /// Пошаговая заглушка для группы: только fake и синтетические split,
    /// а не дополнительные копии исходных пакетов. Правильный план содержит
    /// каждый индекс части ровно раз. До первого callback все оригиналы
    /// атомарно переходят в Batch; на любой ошибке/неопределённости все они
    /// остаются Uncertain. Метаданные частей не заданы. Stop после начала не
    /// прерывает операции, callback обязан быть офлайн (не обеспечено типом).
    /// Ни действия, ни склейка, ни порядок не установлены как поведение e1.
    pub fn run_mock_fragment_group(
        &mut self,
        anchor: Token,
        now: u64,
        plan: &[usize],
        mut mock: impl FnMut(TcpMockView<'_>) -> MockStepResult,
    ) -> Result<MockBatchReport, TcpMockError> {
        self.sync_stop();
        if self.stopped || self.failed {
            return Err(TcpMockError::Group(GroupError::Unavailable));
        }
        if self.active_batch.is_some()
            || self.active_group.is_some()
            || self.active_return.is_some()
        {
            return Err(TcpMockError::Group(GroupError::Busy));
        }
        let Some(group) = self
            .prepared_group
            .as_ref()
            .filter(|g| g.originals.first() == Some(&anchor))
        else {
            return Err(TcpMockError::Group(GroupError::InvalidGroup));
        };
        if !valid_mock_plan(&group.candidate, plan) {
            return Err(TcpMockError::InvalidPlan);
        }
        let ticket = self
            .begin_fragment_group(anchor, now)
            .map_err(TcpMockError::Group)?;
        let report = match self.active_fragment_candidate(ticket) {
            Ok(candidate) => run_tcp_mock_parts(candidate, plan, &self.mock_stop, &mut mock),
            Err(error) => {
                self.fail();
                let _ = self.finish_fragment_group(ticket, ledger::ResultKind::Unknown);
                return Err(TcpMockError::Group(error));
            }
        };
        self.finish_fragment_group(ticket, mock_result(&report))
            .map_err(TcpMockError::Group)?;
        Ok(MockBatchReport {
            stop_observed: report.stop_observed || self.stopped,
            ..report
        })
    }
    pub fn stop(&mut self) {
        self.mock_stop.request_stop();
        self.stopped = true;
        self.ledger.request_stop();
        self.model.stop();
        let active = self.active_batch.map(|(token, _)| token);
        self.prepared.retain(|token, _| Some(*token) == active);
        if self.active_group.is_none() {
            self.prepared_group = None;
        }
    }
    /// Событие mock-источника, не подтверждение опустошения драйвера.
    pub fn source_end(&mut self) -> Result<(), ledger::Error> {
        self.sync_stop();
        self.ledger.source_end()
    }
    pub fn take_held_for_review(&mut self, token: Token) -> Result<Packet<M>, ledger::Error> {
        self.sync_stop();
        let result = self.ledger.take_held_for_review(token);
        if result.is_ok() {
            self.ungroup(token);
            self.remove_deferred(token);
        }
        if self.ledger.snapshot().fault {
            self.fail();
        }
        result
    }
}

/// Ошибки только учебной сборки группы; ни один успех не разрешает live I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupError {
    Unavailable,
    Busy,
    ClockWentBackwards,
    InvalidGroup,
    InvalidShape,
    Tracking(connections::Error),
    NotSelected,
    WrongFakeKind,
    OverlapUnsupported,
    Construction(synthetic_uz1::Error),
    AssetPanic,
    Ledger(ledger::Error),
    BadTicket,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPreparedInfo {
    /// Только идентификатор подготовленной офлайн-группы.
    pub anchor: Token,
    pub originals: Vec<Token>,
    pub matched_domain: String,
    pub evidence: Evidence,
    pub parts: usize,
}
struct GroupPrepared {
    originals: Vec<Token>,
    candidate: Candidate,
    identity: (FlowKey, connections::Token),
    evidence: Evidence,
    matched_domain: String,
}

// Жёстко ограниченный и консервативный учебный merge: это НЕ означает, что e1
// объединяет пакеты, что метаданные взаимозаменяемы или что это можно отправлять.
fn join_synthetic_packets(packets: &[&[u8]]) -> Result<Vec<u8>, GroupError> {
    use super::{checksum::verify_tcp, desync::write_checksums, packet::Protocol, tcp_options};
    if !(2..=32).contains(&packets.len()) {
        return Err(GroupError::InvalidGroup);
    }
    let mut header: Option<Vec<u8>> = None;
    let mut output = Vec::new();
    let mut expected_seq = None;
    let mut header_len = 0;
    let mut ipv6 = false;
    let mut last_flags = 0u8;
    for (i, raw) in packets.iter().enumerate() {
        let parsed = parse_ip(raw).map_err(|_| GroupError::InvalidShape)?;
        let tcp = parsed.tcp.ok_or(GroupError::InvalidShape)?;
        if parsed.protocol != Protocol::Tcp
            || tcp.reserved_and_ns != 0
            || tcp.urgent_pointer != 0
            || parsed.payload.is_empty()
            || !matches!(tcp.flags, 0x10 | 0x18)
            || (i + 1 < packets.len() && tcp.flags & 0x08 != 0)
        {
            return Err(GroupError::InvalidShape);
        }
        if !tcp.options.is_empty() {
            // Только существующий TS с заполнением NOP/EOL; никакого SACK.
            // Совпадение бинарных options на каждом сегменте ниже не является
            // проверкой согласования timestamp или PAWS.
            let options = tcp_options::parse(tcp.options, false, true)
                .map_err(|_| GroupError::InvalidShape)?;
            if options.timestamp.is_none() || !options.sack_blocks.is_empty() {
                return Err(GroupError::InvalidShape);
            }
        }
        let v6 = raw[0] >> 4 == 6;
        let ip_len = if v6 { 40 } else { 20 };
        let declared = if v6 {
            40 + u16::from_be_bytes([raw[4], raw[5]]) as usize
        } else {
            u16::from_be_bytes([raw[2], raw[3]]) as usize
        };
        if declared != raw.len()
            || (!v6 && (raw[0] & 0x0f != 5 || raw[6] & 0x80 != 0))
            || verify_tcp(raw).is_err()
        {
            return Err(GroupError::InvalidShape);
        }
        let hlen = ip_len + 20 + tcp.options.len();
        let mut canonical = raw[..hlen].to_vec();
        if v6 {
            canonical[4..6].fill(0);
        } else {
            canonical[2..6].fill(0); // длина и IPv4 ID могут различаться
            canonical[10..12].fill(0);
        }
        canonical[ip_len + 4..ip_len + 8].fill(0); // sequence
        canonical[ip_len + 13] &= !0x08; // только последний может иметь PSH
        canonical[ip_len + 16..ip_len + 18].fill(0); // checksum
        if let Some(first) = &header {
            if v6 != ipv6 || *first != canonical || expected_seq != Some(tcp.sequence) {
                return Err(GroupError::InvalidShape);
            }
        } else {
            ipv6 = v6;
            header_len = hlen;
            header = Some(canonical);
            output.extend_from_slice(&raw[..hlen]);
        }
        let new_len = output
            .len()
            .checked_add(parsed.payload.len())
            .ok_or(GroupError::InvalidShape)?;
        if new_len - header_len > 16384
            || (if ipv6 { new_len - 40 } else { new_len }) > u16::MAX as usize
        {
            return Err(GroupError::InvalidShape);
        }
        output.extend_from_slice(parsed.payload);
        expected_seq = Some(tcp.sequence.wrapping_add(parsed.payload.len() as u32));
        last_flags = tcp.flags;
    }
    let ip_len = if ipv6 { 40 } else { 20 };
    output[ip_len + 13] = last_flags;
    let output_len = output.len();
    if ipv6 {
        output[4..6].copy_from_slice(&((output_len - 40) as u16).to_be_bytes());
    } else {
        output[2..4].copy_from_slice(&(output_len as u16).to_be_bytes());
    }
    write_checksums(&mut output, ipv6, ip_len);
    Ok(output)
}
