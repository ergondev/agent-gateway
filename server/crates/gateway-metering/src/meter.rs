use std::sync::Arc;

use chrono::{DateTime, Utc};
use gateway_core::ProviderKind;
use gateway_store::StoreError;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::breaker::{CircuitBreaker, RunningTurn};
use crate::day::IctDay;
use crate::ledger::{Attribution, LedgerStore, NewTurn, Receipt};
use crate::policy::{is_model_name, AppPolicy, CapReached, Caps, Charge};
use crate::pricing::{PriceCatalog, PriceError};
use crate::refusal::{MeteringError, Refusal};
use crate::runaway::{Fingerprint, Scope};
use crate::usage::Usage;

/// Admits turns under the policy of their app, and records what they use.
#[derive(Clone)]
pub struct Meter {
    prices: Arc<PriceCatalog>,
    ledger: Arc<dyn LedgerStore>,
    breaker: CircuitBreaker,
}

/// A turn that asks to start.
#[derive(Debug, Clone)]
pub struct TurnRequest {
    pub attribution: Attribution,
    /// The most that the turn is likely to use, such as the size of the prompt and its output token limit.
    ///
    /// It counts toward the daily caps until the turn settles.
    pub estimate: Usage,
    /// Shows the breaker when a session sends the same request again and again.
    pub fingerprint: Option<Fingerprint>,
}

/// What the provider bills for a turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bill {
    Usage(Usage),
    /// The provider refused the turn, or never got it.
    Nothing,
    /// The answer stopped before the provider reported its use. The turn pays its reservation.
    Unknown,
}

/// How a turn ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnReport {
    pub bill: Bill,
    pub status_code: Option<u16>,
    /// Whether the client caused a failure, or a tool of the client failed. A row of such turns opens the circuit.
    ///
    /// `None` when the result says nothing about the client, such as an outage of the provider.
    pub failed: Option<bool>,
}

impl TurnReport {
    pub fn answered(usage: Usage) -> Self {
        Self {
            bill: Bill::Usage(usage),
            status_code: Some(200),
            failed: Some(false),
        }
    }

    /// The provider refused the turn and bills nothing.
    pub fn refused(status_code: u16) -> Self {
        // These depend on the provider account or its load, not on the request.
        let not_the_client = matches!(status_code, 401 | 403 | 408 | 429);
        let failed = (400..500).contains(&status_code) && !not_the_client;
        Self {
            bill: Bill::Nothing,
            status_code: Some(status_code),
            failed: failed.then_some(true),
        }
    }

    pub fn interrupted() -> Self {
        Self {
            bill: Bill::Unknown,
            status_code: None,
            failed: None,
        }
    }
}

impl Meter {
    pub fn new(
        prices: PriceCatalog,
        ledger: Arc<dyn LedgerStore>,
        breaker: CircuitBreaker,
    ) -> Self {
        Self {
            prices: Arc::new(prices),
            ledger,
            breaker,
        }
    }

    pub fn ledger(&self) -> &dyn LedgerStore {
        self.ledger.as_ref()
    }

    pub fn breaker(&self) -> &CircuitBreaker {
        &self.breaker
    }

    /// Checks the model, the caps and the breaker, and reserves the estimate.
    ///
    /// Send the turn to the provider only after this returns a [`Turn`].
    pub async fn admit(
        &self,
        request: TurnRequest,
        policy: &AppPolicy,
        now: DateTime<Utc>,
    ) -> Result<Turn, MeteringError> {
        let attribution = request.attribution;
        let named = is_model_name(&attribution.model);
        if !named || !policy.allows_model(&attribution.model) {
            return Err(Refusal::ModelNotAllowed {
                app_id: attribution.app_id,
                // An invalid name can be very long, so the refusal does not repeat it.
                model: if named {
                    attribution.model
                } else {
                    String::new()
                },
            }
            .into());
        }
        let limits = TurnLimits {
            daily: policy.daily,
            request: policy.request,
        };
        let needed = self.needed(&attribution, &limits, &request.estimate)?;
        // A turn that needs more than a whole day allows can never pass, so its client must not wait for the next day.
        if let Some(reached) = limits.daily.refuse_turn(Charge::default(), needed) {
            return Err(Refusal::RequestCapReached(reached).into());
        }
        let scope = attribution.scope();
        self.breaker.check(&scope, now).await?;

        let turn = NewTurn {
            admitted_at: now,
            reserved: limits.daily.hold(needed),
            attribution,
        };
        // A task of its own runs to its end when the client goes away. The turn that nobody takes then closes itself.
        let start = self.clone().start(turn, limits, scope, request.fingerprint);
        let start = self.breaker.background().spawn(start.in_current_span());
        let mut turn = start.await.map_err(|error| {
            StoreError::Unavailable(format!("the admission did not finish: {error}"))
        })??;
        turn.reservation.started = true;
        turn.running.assume(turn.reservation.held);
        Ok(turn)
    }

    async fn start(
        self,
        turn: NewTurn,
        limits: TurnLimits,
        scope: Scope,
        fingerprint: Option<Fingerprint>,
    ) -> Result<Turn, MeteringError> {
        let now = turn.admitted_at;
        let mut id = self.ledger.reserve(&turn, &limits.daily).await?;
        for _ in 0..CAP_RACES {
            if id.is_some() {
                break;
            }
            self.explain(&turn.attribution.app_id, now, now, |used| {
                limits.daily.refuse_turn(used, turn.reserved)
            })
            .await?;
            id = self.ledger.reserve(&turn, &limits.daily).await?;
        }
        let reservation = Reservation {
            ledger: Arc::clone(&self.ledger),
            breaker: self.breaker.clone(),
            id: id.ok_or_else(busy_caps)?,
            admitted_at: now,
            held: turn.reserved,
            spend_capped: limits.daily.usd_micros.is_some(),
            attribution: turn.attribution,
            started: false,
            receipt: None,
            open: true,
        };
        let turn_id = reservation.id.to_string();
        let running = self.breaker.start(scope, turn_id, fingerprint, now).await?;
        Ok(Turn {
            running,
            reservation,
            meter: self,
            limits,
        })
    }

    /// Prices the use of one turn and compares it with the limits for one request.
    fn needed(
        &self,
        turn: &Attribution,
        limits: &TurnLimits,
        usage: &Usage,
    ) -> Result<Charge, Refusal> {
        let usd_micros = match self.prices.cost(turn.provider, &turn.model, usage) {
            Ok(cost) => cost,
            Err(PriceError::Overflow) => i64::MAX,
            Err(source) if limits.limits_spend() => {
                return Err(Refusal::ModelNotPriced {
                    app_id: turn.app_id.clone(),
                    source,
                });
            }
            Err(_) => 0,
        };
        let needed = Charge {
            usd_micros,
            tokens: usage.capped_tokens_i64(),
        };
        match limits.request.refuse_turn(Charge::default(), needed) {
            Some(reached) => Err(Refusal::RequestCapReached(reached)),
            None => Ok(needed),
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

/// How often a turn asks again when the caps have room after a refusal.
const CAP_RACES: usize = 5;

fn busy_caps() -> StoreError {
    StoreError::Conflict("the daily use of the app changes too fast, try again".to_string())
}

#[derive(Debug, Clone, Copy)]
struct TurnLimits {
    daily: Caps,
    request: Caps,
}

impl TurnLimits {
    fn limits_spend(&self) -> bool {
        self.daily.usd_micros.is_some() || self.request.usd_micros.is_some()
    }
}

/// A turn that may run. Call [`Turn::settle`] when it ends.
///
/// A turn that is dropped without it, for example because its client went away, pays its reservation.
pub struct Turn {
    running: RunningTurn,
    reservation: Reservation,
    meter: Meter,
    limits: TurnLimits,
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

    /// Records what serves the turn now, after a failover to another account, provider or model.
    pub fn served_by(
        &mut self,
        provider: ProviderKind,
        account_id: Option<String>,
        model: impl Into<String>,
    ) {
        let attribution = &mut self.reservation.attribution;
        attribution.provider = provider;
        attribution.account_id = account_id;
        attribution.model = model.into();
    }

    /// Makes sure that the turn may use this much in total, counted from its start.
    ///
    /// Call it for a stream or a voice session before each next part, with the use so far and the use of that part.
    /// Stop the turn when this returns an error. It writes to the store each time, so use parts of some seconds.
    pub async fn cover(&mut self, usage: &Usage, now: DateTime<Utc>) -> Result<(), MeteringError> {
        let Reservation {
            id,
            attribution,
            admitted_at,
            held,
            ..
        } = &mut self.reservation;
        let needed = self.meter.needed(attribution, &self.limits, usage)?;
        let more = self.limits.daily.hold(needed).above(*held);
        if more != Charge::default() {
            let reserved = held.plus(more);
            let daily = &self.limits.daily;
            let mut raised = self.meter.ledger.raise(*id, reserved, daily).await?;
            for _ in 0..CAP_RACES {
                if raised {
                    break;
                }
                self.meter
                    .explain(&attribution.app_id, *admitted_at, now, |used| {
                        daily.refuse_more(used, more)
                    })
                    .await?;
                raised = self.meter.ledger.raise(*id, reserved, daily).await?;
            }
            if !raised {
                return Err(busy_caps().into());
            }
            *held = reserved;
            self.running.assume(reserved);
        }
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
            meter,
            ..
        } = self;
        let receipt = reservation.receipt(&report, &meter.prices, now);
        let used = receipt.charge;
        // When this future is dropped, the background writes the same receipt.
        reservation.receipt = Some(receipt);
        let (settled, ended) =
            tokio::join!(reservation.settle(), running.end(used, report.failed, now));
        settled.and(ended)
    }
}

/// The place of one turn in the ledger.
struct Reservation {
    ledger: Arc<dyn LedgerStore>,
    breaker: CircuitBreaker,
    id: i64,
    attribution: Attribution,
    admitted_at: DateTime<Utc>,
    held: Charge,
    spend_capped: bool,
    /// The turn can have reached the provider.
    started: bool,
    /// The end of the turn, when it is known.
    receipt: Option<Receipt>,
    open: bool,
}

impl Reservation {
    async fn settle(&mut self) -> Result<(), StoreError> {
        if let Some(receipt) = &self.receipt {
            self.ledger.settle(self.id, receipt).await?;
            self.open = false;
        }
        Ok(())
    }

    fn receipt(&self, report: &TurnReport, prices: &PriceCatalog, now: DateTime<Utc>) -> Receipt {
        let Attribution {
            provider, model, ..
        } = &self.attribution;
        // The part of the reservation that stands in for an unknown cost.
        let held_cost = self.spend_capped.then_some(self.held.usd_micros);
        let (usage, tokens, cost_usd_micros, estimated) = match report.bill {
            Bill::Nothing => (Usage::default(), 0, Some(0), false),
            Bill::Unknown => (Usage::default(), self.held.tokens, held_cost, true),
            Bill::Usage(usage) => {
                let tokens = usage.capped_tokens_i64();
                match prices.cost(*provider, model, &usage) {
                    Ok(cost) => (usage, tokens, Some(cost), false),
                    Err(error) => {
                        tracing::warn!(turn = self.id, %error, "the cost of a turn is not known");
                        (usage, tokens, held_cost, self.spend_capped)
                    }
                }
            }
        };
        Receipt {
            settled_at: now,
            provider: *provider,
            account_id: self.attribution.account_id.clone(),
            model: model.clone(),
            usage,
            cost_usd_micros,
            estimated,
            charge: Charge {
                usd_micros: cost_usd_micros.unwrap_or(0),
                tokens,
            },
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
            let mut report = TurnReport::interrupted();
            if !self.started {
                report.bill = Bill::Nothing;
            }
            self.receipt(&report, &PriceCatalog::empty(), Utc::now())
        });
        let (ledger, id) = (Arc::clone(&self.ledger), self.id);
        self.breaker.finish_in_background(move || {
            let (ledger, receipt) = (Arc::clone(&ledger), receipt.clone());
            async move { ledger.settle(id, &receipt).await }
        });
    }
}
