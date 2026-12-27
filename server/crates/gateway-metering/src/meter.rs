use std::sync::Arc;

use chrono::{DateTime, Utc};
use gateway_core::ProviderKind;
use gateway_store::StoreError;
use tokio_util::sync::CancellationToken;

use crate::breaker::{CircuitBreaker, Clock, RunningTurn};
use crate::day::IctDay;
use crate::ledger::{Attribution, LedgerStore, NewTurn, Receipt};
use crate::policy::{is_model_name, AppPolicy, CapReached, Caps, Charge};
use crate::pricing::{LivePriceCatalog, PriceCatalog, PriceError};
use crate::refusal::{MeteringError, Refusal};
use crate::runaway::{Fingerprint, Outcome};
use crate::usage::Usage;

/// Admits turns under the policy of their app, and records what they use.
#[derive(Clone)]
pub struct Meter {
    prices: LivePriceCatalog,
    ledger: Arc<dyn LedgerStore>,
    breaker: CircuitBreaker,
}

/// A turn that asks to start.
#[derive(Debug, Clone)]
pub struct TurnRequest {
    pub attribution: Attribution,
    /// The most that the turn can use, such as the size of the prompt and its output token limit.
    ///
    /// It counts toward the daily caps until the turn settles. It is all that holds back turns that run at the same time,
    /// so turns with a low estimate can pass a cap together.
    pub estimate: Usage,
    /// Shows the breaker when a session sends the same request again and again.
    pub fingerprint: Option<Fingerprint>,
}

/// What the provider bills for the last request of a turn. Most turns have only one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bill {
    Usage(Usage),
    /// The provider refused the request or never got it, or [`Turn::add_request`] has it already.
    Nothing,
    /// The answer stopped before the provider reported its use. The turn pays its reservation.
    Unknown,
}

/// How a turn ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnReport {
    pub bill: Bill,
    pub status_code: Option<u16>,
    /// A row of turns with [`Outcome::ClientFault`] opens the circuit.
    pub outcome: Outcome,
}

impl TurnReport {
    pub fn answered(usage: Usage) -> Self {
        Self {
            bill: Bill::Usage(usage),
            status_code: Some(200),
            outcome: Outcome::Answered,
        }
    }

    /// The provider refused the turn and bills nothing.
    pub fn refused(status_code: u16) -> Self {
        // These depend on the provider account or its load, not on the request.
        let not_the_client = matches!(status_code, 401 | 402 | 403 | 408 | 429);
        let client_fault = (400..500).contains(&status_code) && !not_the_client;
        Self {
            bill: Bill::Nothing,
            status_code: Some(status_code),
            outcome: if client_fault {
                Outcome::ClientFault
            } else {
                Outcome::ProviderFault
            },
        }
    }

    pub fn interrupted() -> Self {
        Self {
            bill: Bill::Unknown,
            status_code: None,
            outcome: Outcome::Unknown,
        }
    }
}

impl Meter {
    pub fn new(
        prices: PriceCatalog,
        ledger: Arc<dyn LedgerStore>,
        breaker: CircuitBreaker,
    ) -> Self {
        Self::with_live_prices(LivePriceCatalog::new(prices), ledger, breaker)
    }

    pub fn with_live_prices(
        prices: LivePriceCatalog,
        ledger: Arc<dyn LedgerStore>,
        breaker: CircuitBreaker,
    ) -> Self {
        Self {
            prices,
            ledger,
            breaker,
        }
    }

    pub fn prices(&self) -> &LivePriceCatalog {
        &self.prices
    }

    pub fn ledger(&self) -> &dyn LedgerStore {
        self.ledger.as_ref()
    }

    pub fn breaker(&self) -> &CircuitBreaker {
        &self.breaker
    }

    /// Releases reservations left open by crashed replicas before `older_than`.
    pub async fn reap_abandoned(
        &self,
        older_than: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<u64, StoreError> {
        self.ledger.reap_abandoned(older_than, now).await
    }

    /// Checks the provider, the model, the caps and the breaker, and reserves the estimate.
    ///
    /// Send the turn to the provider only after this returns a [`Turn`].
    pub async fn admit(
        &self,
        request: TurnRequest,
        policy: &AppPolicy,
        now: DateTime<Utc>,
    ) -> Result<Turn, MeteringError> {
        let attribution = request.attribution;
        if !policy.allows_provider(attribution.provider) {
            return Err(Refusal::ProviderNotAllowed {
                app_id: attribution.app_id,
                provider: attribution.provider,
            }
            .into());
        }
        check_model(policy, &attribution.app_id, &attribution.model)?;
        // Pin one immutable catalog snapshot for the entire lifecycle of this turn so a
        // background pricing refresh cannot change rates between admission and settlement.
        let prices = self.prices.current();
        let needed = self.needed(
            &prices,
            &attribution,
            policy,
            &Ended::default(),
            &request.estimate,
        )?;
        // A turn that needs more than a whole day allows can never pass, so its client must not wait for the next day.
        if let Some(reached) = policy.daily.refuse_turn(Charge::default(), needed) {
            return Err(Refusal::ExceedsDailyCap(reached).into());
        }
        let running = self.breaker.enter(attribution.scope(), now).await?;

        let turn = NewTurn {
            admitted_at: now,
            reserved: policy.daily.hold(needed),
            attribution,
        };
        let start = self.clone().start(
            turn,
            needed,
            policy.clone(),
            running,
            request.fingerprint,
            prices,
        );
        let mut turn = self.breaker.run_to_end(start).await?;
        turn.reservation.abandoned = TurnReport::interrupted();
        turn.running.assume(needed);
        Ok(turn)
    }

    async fn start(
        self,
        turn: NewTurn,
        expected: Charge,
        policy: AppPolicy,
        running: RunningTurn,
        fingerprint: Option<Fingerprint>,
        prices: Arc<PriceCatalog>,
    ) -> Result<Turn, MeteringError> {
        let now = turn.admitted_at;
        let mut reservation = Reservation {
            ledger: Arc::clone(&self.ledger),
            breaker: self.breaker.clone(),
            id: self.reserve(&turn, &policy.daily).await?,
            attribution: turn.attribution,
            clock: running.clock,
            policy,
            held: turn.reserved,
            expected,
            ended: Ended::default(),
            abandoned: TurnReport {
                bill: Bill::Nothing,
                ..TurnReport::interrupted()
            },
            receipt: None,
            open: true,
        };
        let turn_id = reservation.id.to_string();
        let running = running.count(turn_id, fingerprint, now).await;
        let running = running.inspect_err(|error| {
            reservation.abandoned.status_code = error.refusal().map(Refusal::http_status);
        })?;
        Ok(Turn {
            running,
            reservation,
            meter: self,
            prices,
        })
    }

    async fn reserve(&self, turn: &NewTurn, daily: &Caps) -> Result<i64, MeteringError> {
        let (app_id, now) = (&turn.attribution.app_id, turn.admitted_at);
        for _ in 0..CAP_RACES {
            if let Some(id) = self.ledger.reserve(turn, daily).await? {
                return Ok(id);
            }
            let refuse = |used| daily.refuse_turn(used, turn.reserved);
            self.explain(app_id, now, now, refuse).await?;
        }
        Err(busy_caps().into())
    }

    /// Raises the reservation of a turn that runs.
    async fn raise(
        &self,
        turn: &Reservation,
        reserved: Charge,
        now: DateTime<Utc>,
    ) -> Result<(), MeteringError> {
        let (app_id, daily) = (&turn.attribution.app_id, &turn.policy.daily);
        let more = reserved.above(turn.held);
        if more == Charge::default() {
            return Ok(());
        }
        for _ in 0..CAP_RACES {
            let raised = self.ledger.raise(app_id, turn.id, reserved, daily).await?;
            if raised {
                return Ok(());
            }
            let refuse = |used| daily.refuse_more(used, more);
            self.explain(app_id, turn.clock.started_at, now, refuse)
                .await?;
        }
        Err(busy_caps().into())
    }

    /// What a turn needs with its next request. Refuses when that is more than one turn may use.
    fn needed(
        &self,
        prices: &PriceCatalog,
        turn: &Attribution,
        policy: &AppPolicy,
        ended: &Ended,
        next: &Usage,
    ) -> Result<Charge, Refusal> {
        let mut total = ended.clone();
        total.add(prices, turn, next);
        check_price(policy, &turn.app_id, total.unpriced)?;
        match policy.request.refuse_turn(Charge::default(), total.charge) {
            Some(reached) => Err(Refusal::RequestCapReached(reached)),
            None => Ok(total.charge),
        }
    }

    /// Finds the cap for which the ledger had no room. Finds none when another turn has made room since then.
    async fn explain(
        &self,
        app_id: &str,
        admitted_at: DateTime<Utc>,
        now: DateTime<Utc>,
        refuse: impl Fn(Charge) -> Option<CapReached>,
    ) -> Result<(), MeteringError> {
        let day = IctDay::of(admitted_at);
        let used = self.ledger.daily_usage(app_id, day).await?.total();
        match refuse(used) {
            Some(reached) => Err(Refusal::DailyCapReached {
                reached,
                // A turn that runs past midnight can start again at once, on the next day.
                resets_at: day.end().max(now),
            }
            .into()),
            None => Ok(()),
        }
    }
}

/// How often a turn asks for room. It asks again only when another turn has made room since the refusal.
const CAP_RACES: usize = 6;

fn busy_caps() -> StoreError {
    StoreError::Unavailable("the daily use of the app changes too fast".to_string())
}

fn check_model(policy: &AppPolicy, app_id: &str, model: &str) -> Result<(), Refusal> {
    let named = is_model_name(model);
    if named && policy.allows_model(model) {
        return Ok(());
    }
    Err(Refusal::ModelNotAllowed {
        app_id: app_id.to_string(),
        // An invalid name can be very long, so the refusal does not repeat it.
        model: if named { model } else { "" }.to_string(),
        mode: policy.model_policy_mode,
    })
}

/// Without a price, a spend cap cannot see what the app uses.
fn check_price(
    policy: &AppPolicy,
    app_id: &str,
    unpriced: Option<PriceError>,
) -> Result<(), Refusal> {
    match unpriced {
        Some(source) if policy.limits_spend() => Err(Refusal::ModelNotPriced {
            app_id: app_id.to_string(),
            source,
        }),
        _ => Ok(()),
    }
}

/// The requests of a turn that ended.
#[derive(Debug, Clone, Default)]
struct Ended {
    usage: Usage,
    charge: Charge,
    /// Why a part of the cost is not known. That part is not in `charge`.
    unpriced: Option<PriceError>,
}

impl Ended {
    /// Adds one request. The size of its prompt selects the price, so two requests never share one price.
    fn add(&mut self, prices: &PriceCatalog, turn: &Attribution, usage: &Usage) {
        let cost = prices.cost(turn.provider, &turn.model, usage);
        self.unpriced = self.unpriced.take().or(cost.unpriced);
        self.usage = self.usage.plus(*usage);
        self.charge = self.charge.plus(Charge {
            usd_micros: cost.usd_micros,
            tokens: usage.capped_tokens_i64(),
        });
    }
}

/// A turn that may run. Call [`Turn::settle`] when it ends.
///
/// A turn that is dropped without it, for example because its client went away, pays its reservation.
pub struct Turn {
    running: RunningTurn,
    reservation: Reservation,
    meter: Meter,
    prices: Arc<PriceCatalog>,
}

impl Turn {
    /// The id of the turn in the ledger.
    pub fn id(&self) -> i64 {
        self.reservation.id
    }

    /// A token that is cancelled when the breaker stops the turn. Give it to the code that runs the turn.
    pub fn abort_token(&self) -> CancellationToken {
        self.running.abort_token()
    }

    /// Waits until the breaker stops the turn, and returns the error for the client.
    pub async fn aborted(&self) -> Refusal {
        self.running.aborted().await
    }

    /// Records what serves the next request of the turn, after a failover to another account, provider or model.
    ///
    /// Refuses a model that the app may not use, or that has no price while the app has a spend cap. When the provider bills
    /// the request that failed, call [`Turn::add_request`] first, because this changes the price. Then call [`Turn::cover`]
    /// with the estimate of the next request, because the new model can cost more.
    pub fn served_by(
        &mut self,
        provider: ProviderKind,
        account_id: Option<String>,
        model: impl Into<String>,
    ) -> Result<(), Refusal> {
        let model = model.into();
        let turn = &mut self.reservation;
        if !turn.policy.allows_provider(provider) {
            return Err(Refusal::ProviderNotAllowed {
                app_id: turn.attribution.app_id.clone(),
                provider,
            });
        }
        check_model(&turn.policy, &turn.attribution.app_id, &model)?;
        let price = self.prices.cost(provider, &model, &Usage::default());
        check_price(&turn.policy, &turn.attribution.app_id, price.unpriced)?;
        turn.attribution.provider = provider;
        turn.attribution.account_id = account_id;
        turn.attribution.model = model;
        Ok(())
    }

    /// Adds a provider request that ended, for a turn that makes more than one, such as an agent run.
    ///
    /// Each request has a price of its own. After this, [`Turn::cover`] and [`Turn::settle`] take the use of the next
    /// request only.
    pub fn add_request(&mut self, usage: &Usage) {
        let turn = &mut self.reservation;
        turn.ended.add(&self.prices, &turn.attribution, usage);
        turn.expected = turn.expected.max(turn.ended.charge);
        self.running.assume(turn.expected);
    }

    /// Makes sure that the turn may use this much for the request that runs, or that comes next.
    ///
    /// Call it for a stream or a voice session before each next part, with the use so far and the use of that part.
    /// Call it for an agent run before each provider request, with the estimate of that request.
    /// Stop the turn when this returns an error. It writes to the store each time, so use parts of some seconds.
    pub async fn cover(&mut self, usage: &Usage, now: DateTime<Utc>) -> Result<(), MeteringError> {
        let turn = &mut self.reservation;
        let meter = &self.meter;
        let needed = meter.needed(
            &self.prices,
            &turn.attribution,
            &turn.policy,
            &turn.ended,
            usage,
        )?;
        let before = turn.expected;
        // When this future is dropped or an answer gets lost, the ledger can hold the new amount. So the turn pays it.
        turn.expected = before.max(needed);
        self.running.assume(turn.expected);
        let reserved = turn.policy.daily.hold(turn.expected);
        if let Err(error) = meter.raise(turn, reserved, now).await {
            if error.refusal().is_some() {
                turn.expected = before;
                self.running.assume(before);
            }
            return Err(error);
        }
        turn.held = reserved;
        self.running.progress(needed, now).await
    }

    /// Records the real use of the turn, in the ledger and for the breaker.
    ///
    /// The use can go over a cap, because the money is spent. The next turn is then refused.
    /// After an error, the write continues in the background for some time.
    pub async fn settle(self, report: TurnReport, now: DateTime<Utc>) -> Result<(), StoreError> {
        let Self {
            running,
            mut reservation,
            prices,
            ..
        } = self;
        let receipt = reservation.receipt(&report, &prices, now);
        let used = match report.bill {
            // The receipt estimates only the measures that have a cap.
            Bill::Unknown => reservation.expected,
            Bill::Usage(_) | Bill::Nothing => receipt.charge(),
        };
        // When this future is dropped, the background writes the same receipt.
        reservation.receipt = Some(receipt);
        let (settled, ended) =
            tokio::join!(reservation.settle(), running.end(used, report.outcome, now));
        settled.and(ended)
    }
}

/// The place of one turn in the ledger.
struct Reservation {
    ledger: Arc<dyn LedgerStore>,
    breaker: CircuitBreaker,
    id: i64,
    attribution: Attribution,
    clock: Clock,
    policy: AppPolicy,
    /// What the ledger holds for the turn: the measures of `expected` that have a daily cap.
    held: Charge,
    /// The most that the turn can use. It is never less than the requests that ended.
    expected: Charge,
    ended: Ended,
    /// How the turn ends when its owner drops it.
    abandoned: TurnReport,
    /// The end of the turn, when it is known.
    receipt: Option<Receipt>,
    open: bool,
}

impl Reservation {
    async fn settle(&mut self) -> Result<(), StoreError> {
        if let Some(receipt) = &self.receipt {
            let app_id = &self.attribution.app_id;
            self.ledger.settle(app_id, self.id, receipt).await?;
            self.open = false;
        }
        Ok(())
    }

    fn receipt(&self, report: &TurnReport, prices: &PriceCatalog, now: DateTime<Utc>) -> Receipt {
        let turn = &self.attribution;
        let mut total = self.ended.clone();
        if let Bill::Usage(last) = &report.bill {
            total.add(prices, turn, last);
        }
        if let Some(error) = &total.unpriced {
            tracing::warn!(turn = self.id, %error, "the cost of a turn is not known");
        }
        let known = total.charge;
        // The reservation stands in for what is not known, but the requests that ended can have used more. Without a spend
        // cap there is no reservation, so the cost is only the part that is known.
        let daily = &self.policy.daily;
        let estimate = daily.hold(self.expected).max(known);
        let has_reservation = daily.usd_micros.is_some();
        let unknown_use = report.bill == Bill::Unknown;
        let unpriced = total.unpriced.is_some() || (unknown_use && !has_reservation);
        let estimated = unknown_use || (unpriced && has_reservation);
        let cost = if estimated { estimate } else { known }.usd_micros;
        let nothing_known = unpriced && !has_reservation && cost == 0;
        Receipt {
            settled_at: now,
            provider: turn.provider,
            account_id: turn.account_id.clone(),
            model: turn.model.clone(),
            usage: total.usage,
            cost_usd_micros: (!nothing_known).then_some(cost),
            charged_tokens: if unknown_use { estimate } else { known }.tokens,
            unpriced,
            estimated,
            status_code: report.status_code,
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        let receipt = self.receipt.take().unwrap_or_else(|| {
            self.receipt(&self.abandoned, &PriceCatalog::empty(), self.clock.now())
        });
        let (ledger, id) = (Arc::clone(&self.ledger), self.id);
        let app_id = self.attribution.app_id.clone();
        self.breaker.finish_in_background(move || {
            let (ledger, app_id, receipt) = (Arc::clone(&ledger), app_id.clone(), receipt.clone());
            async move { ledger.settle(&app_id, id, &receipt).await }
        });
    }
}
