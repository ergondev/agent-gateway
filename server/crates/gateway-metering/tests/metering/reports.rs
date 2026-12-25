use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};
use gateway_core::{ProviderKind, Track};
use gateway_metering::{
    Attribution, Caps, Charge, Dimension, IctDay, LedgerCursor, LedgerRow, Modality, NewTurn,
    Receipt, TimeBucket, Usage, UsageFilter, UsageQuery, UsageRollup,
};

use crate::support::{in_memory, input, on_each_store, postgres, text, utc, Replicas, Store};

on_each_store!(
    a_report_adds_up_by_each_field,
    buckets_start_at_midnight_ict,
    pages_hold_each_turn_once,
    a_total_stops_at_the_largest_number,
);

const DIMENSIONS: [Dimension; 10] = [
    Dimension::AppId,
    Dimension::Project,
    Dimension::IssueId,
    Dimension::AgentId,
    Dimension::SessionId,
    Dimension::Provider,
    Dimension::AccountId,
    Dimension::Model,
    Dimension::Modality,
    Dimension::Track,
];

async fn start(store: &dyn Store, attribution: &Attribution, at: DateTime<Utc>) -> i64 {
    let turn = NewTurn {
        attribution: attribution.clone(),
        admitted_at: at,
        reserved: Charge::default(),
    };
    store
        .reserve(&turn, &Caps::default())
        .await
        .unwrap()
        .unwrap()
}

async fn end(
    store: &dyn Store,
    id: i64,
    served: &Attribution,
    at: DateTime<Utc>,
    usage: Usage,
    cost: Option<i64>,
) {
    let receipt = Receipt {
        settled_at: at,
        provider: served.provider,
        account_id: served.account_id.clone(),
        model: served.model.clone(),
        usage,
        cost_usd_micros: cost,
        charged_tokens: i64::try_from(usage.capped_tokens()).unwrap_or(i64::MAX),
        // A cost can be known in part only.
        unpriced: cost.is_none() || id % 5 == 0,
        estimated: id % 2 == 0,
        status_code: Some(200),
    };
    let app_id = &served.app_id;
    assert!(store.settle(app_id, id, &receipt).await.unwrap());
    // The second end changes nothing.
    assert!(!store.settle(app_id, id, &receipt).await.unwrap());
}

fn by(fields: &[Dimension], bucket: Option<TimeBucket>) -> UsageQuery {
    UsageQuery {
        group_by: fields.iter().copied().collect(),
        bucket,
        ..UsageQuery::default()
    }
}

/// The value of the only field, the number of turns and the cost.
fn short(rollups: &[UsageRollup]) -> Vec<(Option<&str>, i64, i64)> {
    rollups
        .iter()
        .map(|rollup| {
            let value = rollup.group.values().next().and_then(Option::as_deref);
            (value, rollup.turns, rollup.cost_usd_micros)
        })
        .collect()
}

async fn a_report_adds_up_by_each_field(replicas: Replicas) {
    let store = &*replicas[0];
    let at = utc("2026-12-25T03:00:00Z");
    let mut chat = text("s1", 0).attribution;
    chat.project = Some("docs".into());
    chat.issue_id = Some("mo-1".into());
    chat.agent_id = Some("writer".into());
    chat.account_id = Some("main".into());
    let mut voice = chat.clone();
    voice.app_id = "phone".into();
    voice.issue_id = None;
    voice.provider = ProviderKind::ElevenLabs;
    voice.model = "eleven_v4".into();
    voice.modality = Modality::Tts;
    voice.track = Track::OAuthOfficialSdkCli;
    let speech = Usage {
        tts_characters: 40,
        audio_output_ms: 900,
        ..Usage::default()
    };
    for (served, usage, cost) in [
        (&chat, input(10), Some(100)),
        (&chat, input(5), Some(50)),
        (&chat, input(3), None),
        (&voice, speech, Some(7)),
    ] {
        let id = start(store, served, at).await;
        end(store, id, served, at, usage, cost).await;
    }
    start(store, &voice, at).await;

    let report = |query| async move { store.rollup(&query).await.unwrap() };
    let expected = UsageRollup {
        turns: 5,
        open_turns: 1,
        unpriced_turns: 1,
        estimated_turns: 2,
        usage: Usage {
            input_tokens: 18,
            ..speech
        },
        cost_usd_micros: 157,
        charged_tokens: 18,
        ..UsageRollup::default()
    };
    assert_eq!(report(UsageQuery::default()).await, [expected]);
    for (field, chat, voice) in [
        (Dimension::AppId, Some("billing"), Some("phone")),
        (Dimension::Provider, Some("anthropic"), Some("elevenlabs")),
        (Dimension::Model, Some("claude-opus-5-6"), Some("eleven_v4")),
        (Dimension::Modality, Some("text"), Some("tts")),
        (
            Dimension::Track,
            Some("direct_http"),
            Some("oauth_official_sdk_cli"),
        ),
    ] {
        let groups = report(by(&[field], None)).await;
        assert_eq!(short(&groups), [(chat, 3, 150), (voice, 2, 7)]);
    }
    for (field, value) in [
        (Dimension::Project, "docs"),
        (Dimension::AgentId, "writer"),
        (Dimension::SessionId, "s1"),
        (Dimension::AccountId, "main"),
    ] {
        let groups = report(by(&[field], None)).await;
        assert_eq!(short(&groups), [(Some(value), 5, 157)]);
    }
    // Turns without an issue are a group of their own.
    let groups = report(by(&[Dimension::IssueId], None)).await;
    assert_eq!(short(&groups), [(None, 2, 7), (Some("mo-1"), 3, 150)]);
    let json = serde_json::to_value(&groups[0].group).unwrap();
    assert_eq!(json, serde_json::json!({ "issue_id": null }));

    let mut query = by(&[Dimension::Model], None);
    query.filter.matches = BTreeMap::from([
        (Dimension::AppId, "phone".into()),
        (Dimension::Project, "docs".into()),
    ]);
    assert_eq!(
        short(&report(query.clone()).await),
        [(Some("eleven_v4"), 2, 7)]
    );
    // A value is data, never a part of the statement.
    let quote = "x' OR 'a' = 'a".to_string();
    query.filter.matches.insert(Dimension::AppId, quote);
    assert_eq!(report(query).await, []);
}

async fn buckets_start_at_midnight_ict(replicas: Replicas) {
    let store = &*replicas[0];
    let served = text("s", 0).attribution;
    let midnight = utc("2026-12-24T17:00:00Z");
    let before = midnight - TimeDelta::microseconds(1);
    let last = midnight + TimeDelta::days(1) - TimeDelta::microseconds(1);
    for (at, cost) in [(before, 1), (midnight, 10), (last, 100)] {
        let id = start(store, &served, at).await;
        // The turn belongs to the time of its start.
        let late = at + TimeDelta::days(3);
        end(store, id, &served, late, input(1), Some(cost)).await;
    }
    let report = |query| async move {
        let rollups = store.rollup(&query).await.unwrap();
        let short = |r: UsageRollup| (r.bucket_start.unwrap(), r.cost_usd_micros);
        rollups.into_iter().map(short).collect::<Vec<_>>()
    };
    let days = report(by(&[], Some(TimeBucket::Day))).await;
    let day_before = midnight - TimeDelta::days(1);
    assert_eq!(days, [(day_before, 1), (midnight, 110)]);
    let hours = report(by(&[], Some(TimeBucket::Hour))).await;
    let hour = TimeDelta::hours(1);
    let expected = [
        (midnight - hour, 1),
        (midnight, 10),
        (midnight + hour * 23, 100),
    ];
    assert_eq!(hours, expected);

    // The start of a report is part of it, and its end is not.
    let day = IctDay::of(midnight);
    let mut query = by(&[], Some(TimeBucket::Day));
    query.filter.since = Some(day.start());
    query.filter.until = Some(day.end());
    assert_eq!(report(query.clone()).await, [(midnight, 110)]);
    query.filter.until = Some(last);
    assert_eq!(report(query).await, [(midnight, 10)]);
}

async fn pages_hold_each_turn_once(replicas: Replicas) {
    let store = &*replicas[0];
    let served = text("s", 0).attribution;
    let at = utc("2026-12-25T03:00:00Z");
    // Many turns start in the same microsecond, and some rows arrive out of order.
    for number in 0..23 {
        let start_at = at - TimeDelta::seconds(number * 7 % 3);
        start(store, &served, start_at).await;
    }
    let all = UsageFilter::default();
    let rows = store.rows(&all, None, 100).await.unwrap();
    assert_eq!(rows.len(), 23);
    assert!(rows.is_sorted_by_key(|row| std::cmp::Reverse((row.admitted_at, row.id))));

    let mut pages: Vec<LedgerRow> = Vec::new();
    loop {
        let after = pages.last().map(LedgerCursor::from);
        let page = store.rows(&all, after, 5).await.unwrap();
        // New turns come before the first page, so they do not move the pages after it.
        start(store, &served, at + TimeDelta::seconds(1)).await;
        if page.is_empty() {
            break;
        }
        pages.extend(page);
    }
    assert_eq!(pages, rows);

    let json = serde_json::to_string(&rows).unwrap();
    assert_eq!(serde_json::from_str::<Vec<LedgerRow>>(&json).unwrap(), rows);
}

async fn a_total_stops_at_the_largest_number(replicas: Replicas) {
    let store = &*replicas[0];
    let served = text("s", 0).attribution;
    let at = utc("2026-12-25T03:00:00Z");
    for _ in 0..2 {
        let id = start(store, &served, at).await;
        end(store, id, &served, at, input(u64::MAX), Some(i64::MAX)).await;
    }
    let day = store.daily_usage("billing", IctDay::of(at)).await.unwrap();
    let full = Charge {
        usd_micros: i64::MAX,
        tokens: i64::MAX,
    };
    assert_eq!(day.settled, full);
    let total = store.rollup(&UsageQuery::default()).await.unwrap();
    assert_eq!(total[0].cost_usd_micros, i64::MAX);
    assert_eq!(total[0].charged_tokens, i64::MAX);
    assert_eq!(total[0].usage, input(i64::MAX as u64));
    let rows = store.rows(&UsageFilter::default(), None, 1).await.unwrap();
    assert_eq!(rows[0].usage, input(i64::MAX as u64));
}

/// Writes the same 400 turns to the store each time.
async fn write_mixed_turns(store: &dyn Store) {
    let mut seed = 7_u64;
    let mut pick = |count: u64| {
        // The constants of a common linear congruential generator.
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) % count
    };
    let name = |prefix: &str, number: u64| (number > 0).then(|| format!("{prefix}-{number}"));
    let first = utc("2026-12-23T15:00:00Z");
    for _ in 0..400 {
        let served = Attribution {
            app_id: format!("app-{}", pick(3)),
            project: name("project", pick(3)),
            issue_id: name("Issue", pick(4)),
            agent_id: name("agent", pick(3)),
            session_id: name("session", pick(20)),
            provider: [
                ProviderKind::OpenAi,
                ProviderKind::Anthropic,
                ProviderKind::Deepgram,
            ][pick(3) as usize],
            account_id: name("account", pick(3)),
            model: format!("model-{}", pick(4)),
            modality: [
                Modality::Text,
                Modality::Tts,
                Modality::Stt,
                Modality::Realtime,
                Modality::VoiceDesign,
            ][pick(5) as usize],
            track: [Track::DirectHttp, Track::OAuthOfficialSdkCli][pick(2) as usize],
        };
        let at = first + TimeDelta::minutes(pick(4_000) as i64);
        let id = start(store, &served, at).await;
        if pick(10) > 0 {
            let usage = Usage {
                input_tokens: pick(1_000),
                output_tokens: pick(1_000),
                cache_read_tokens: pick(1_000),
                cache_read_audio_tokens: pick(1_000),
                cache_write_tokens: pick(1_000),
                cache_write_long_tokens: pick(1_000),
                reasoning_tokens: pick(1_000),
                tts_characters: pick(1_000),
                audio_input_ms: pick(1_000),
                audio_output_ms: pick(1_000),
                audio_input_tokens: pick(1_000),
                audio_output_tokens: pick(1_000),
                extra_usd_micros: pick(1_000),
            };
            let cost = (pick(8) > 0).then(|| pick(1_000_000) as i64);
            end(store, id, &served, at, usage, cost).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn both_stores_give_the_same_reports() {
    let Some([postgres, _]) = postgres().await else {
        return;
    };
    let [memory, _] = in_memory();
    tokio::join!(write_mixed_turns(&*postgres), write_mixed_turns(&*memory));

    let filters = [
        UsageFilter::default(),
        UsageFilter {
            since: Some(utc("2026-12-24T17:00:00Z")),
            until: Some(utc("2026-12-25T17:00:00Z")),
            matches: BTreeMap::from([(Dimension::AppId, "app-1".into())]),
        },
    ];
    for filter in filters {
        let rows = memory.rows(&filter, None, 1_000).await.unwrap();
        assert!(rows.len() > 30);
        assert_eq!(postgres.rows(&filter, None, 1_000).await.unwrap(), rows);
        // Each field, each pair of fields, no field, and all fields.
        let pairs = DIMENSIONS
            .iter()
            .flat_map(|a| DIMENSIONS.map(|b| BTreeSet::from([*a, b])));
        let sets: BTreeSet<_> = pairs.chain([BTreeSet::new(), DIMENSIONS.into()]).collect();
        assert_eq!(sets.len(), 57);
        for group_by in sets {
            for bucket in [None, Some(TimeBucket::Hour), Some(TimeBucket::Day)] {
                let query = UsageQuery {
                    filter: filter.clone(),
                    group_by: group_by.clone(),
                    bucket,
                };
                let expected = memory.rollup(&query).await.unwrap();
                let turns: i64 = expected.iter().map(|rollup| rollup.turns).sum();
                assert_eq!(turns, rows.len() as i64);
                assert_eq!(
                    postgres.rollup(&query).await.unwrap(),
                    expected,
                    "{query:?}"
                );
            }
        }
    }
}
